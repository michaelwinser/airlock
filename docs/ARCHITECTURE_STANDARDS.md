# Airlock: Architecture Standards

| | |
|---|---|
| Status | v0.1 |
| Applies to | All code, configuration and schemas in this repository |
| Companion docs | [DESIGN.md](DESIGN.md) (what we are building), [CODING_STANDARDS.md](CODING_STANDARDS.md) (how code is written), [../AGENTS.md](../AGENTS.md) (agent entry point) |

## How to use this document

- DESIGN.md describes the system. This document states the **rules that keep it that shape**.
- Rules have IDs (for example `ARCH-PLANE-1`). Cite them in reviews and PR descriptions.
- **MUST** and **MUST NOT** are hard rules. A change that breaks one needs an accepted ADR first (§12).
- **SHOULD** rules may be broken with a written reason in the PR.
- When this document and the code disagree, the code is wrong, unless an ADR says otherwise. When this document and DESIGN.md disagree, raise it. Do not pick one silently.

---

## 1. System boundaries

```
 package clients ──► airlock-edge ──► engine (git-pkgs/proxy) ──► upstream registries
                         │  ▲
          events (push)  │  │  snapshots (pull)
                         ▼  │
 airlockctl / web UI ──► airlock-cp ──► PostgreSQL
 webhooks, connectors ◄─┘
```

| ID | Rule |
|---|---|
| ARCH-PLANE-1 | The **data plane** (`airlock-edge` and the engine) MUST NOT make a synchronous call to the control plane while serving a package client request. Every request-time decision uses local state: the snapshot, the spool and the engine. |
| ARCH-PLANE-2 | The planes communicate over exactly two channels: **snapshots** (control plane → data plane, pulled by the edge) and **events** (data plane → control plane, pushed from a durable spool). The only exception is off-path reads of artifact bytes through signed, short-lived URLs (DESIGN §3). A new channel needs an ADR. |
| ARCH-PLANE-3 | The data plane MUST NOT hold authoritative state. Everything it persists is a cache of control-plane state (the snapshot), a buffer of events not yet delivered (the spool), or engine cache content. |
| ARCH-PLANE-4 | The data plane MUST keep serving cached, allowed packages when the control plane is unavailable. Behaviour for unknown versions follows the snapshot's explicit `failMode`, never an accident of error handling. |
| ARCH-PLANE-5 | `airlockctl` and the web UI are **pure API clients** of `airlock-cp`. They MUST NOT access the database, the edge or the engine directly. |
| ARCH-PLANE-6 | Every capability the CLI or UI shows MUST be available from the public API as JSON. Exports and dashboards are views over API read models. |

## 2. The engine boundary

The engine is [git-pkgs/proxy](https://github.com/git-pkgs/proxy), which is GPL-3.0. Airlock is MIT.

| ID | Rule |
|---|---|
| ARCH-ENG-1 | Airlock interacts with the engine **only** through: its HTTP endpoints, its configuration file, its reload command or signal, its scanner HTTP contract, and its access log. |
| ARCH-ENG-2 | Airlock code MUST NOT import engine Go packages, and MUST NOT copy engine source code, even small snippets. This keeps the MIT/GPL boundary clean. Re-implementing behaviour from the engine's *documentation* is fine. |
| ARCH-ENG-3 | Airlock MUST NOT read or write the engine's database or storage directly. |
| ARCH-ENG-4 | The engine version is pinned in `third_party/engine/VERSION`, as an image digest. Changing it requires the engine contract test suite to pass. Record the reason in `docs/engine.md`. |
| ARCH-ENG-5 | Engine configuration in a managed deployment is **generated** by `airlock-edge` from an operator base file plus the snapshot. Nothing else writes it. |
| ARCH-ENG-6 | Gaps in the engine are closed **upstream first** (DESIGN §11). An Airlock-side workaround MUST be isolated in one package, marked with the upstream item ID (`// Workaround for U1; remove when …`), and listed in `docs/engine.md`. |
| ARCH-ENG-7 | Engine patches, if ever needed, live only in `third_party/engine/patches/` and are built separately. They are GPL-3.0. |

## 3. Binaries and code layout

```
cmd/<binary>/            main.go only: flags, config load, wiring, run. No logic.
internal/cp/<module>/    control-plane modules (§4)
internal/edge/<subsys>/  data-plane subsystems: gateway, classify, admission, sync, shipper, spool
internal/ctl/            airlockctl commands and rendering
internal/shared/<pkg>/   code used by more than one binary: snapshot, events, identity, purl helpers, obs, config
api/                     openapi.yaml, schemas/*.json — the source of truth for interfaces
migrations/              control-plane SQL migrations
test/e2e/                end-to-end scenarios; test/fixtureregistry/ (§9)
third_party/engine/      engine pin, contract tests, patches
deploy/                  compose, k8s, examples
docs/                    PRD, DESIGN, ROADMAP, standards, adr/, engine.md, ecosystems.md
```

| ID | Rule |
|---|---|
| ARCH-LAYOUT-1 | `internal/shared/...` MUST NOT import `internal/cp/...`, `internal/edge/...` or `internal/ctl/...`. |
| ARCH-LAYOUT-2 | `internal/edge/...` MUST NOT import `internal/cp/...`, and the reverse is also forbidden. The planes share only `internal/shared/` and the generated types from `api/`. |
| ARCH-LAYOUT-3 | `internal/ctl/...` imports only the generated API client and `internal/shared/...`. |
| ARCH-LAYOUT-4 | `cmd/*/main.go` contains wiring only. Any logic in it is untested logic. |
| ARCH-LAYOUT-5 | Import rules are enforced by an architecture test (`internal/archtest`) that runs in `make check`. A new rule in this section MUST come with a new assertion in that test. |

## 4. Control-plane modules

`airlock-cp` is a modular monolith. The modules are `api`, `identity`, `ledger`, `catalog`, `policy`, `vuln`, `sbom`, `connectors`, `jobs` and `reports`. DESIGN §4.3 describes each.

| ID | Rule |
|---|---|
| ARCH-MOD-1 | Each module exposes a **root package** (`internal/cp/<module>`) containing its `Service` interface, domain types and errors. The implementation lives in sub-packages (`store`, `worker` and so on). Other modules MUST import only the root package. |
| ARCH-MOD-2 | Modules depend on each other through interfaces, injected in `cmd/airlock-cp` or `internal/cp/app`, which `main` delegates to (the composition roots, the only code that may import a module's sub-packages). Cycles are forbidden. If module A needs B and B needs A, extract an event or a third module. |
| ARCH-MOD-3 | Each module owns one Postgres schema (`identity.*`, `ledger.*` and so on). A module MUST NOT read or write another module's tables. |
| ARCH-MOD-4 | Cross-module reads for reporting go through **published views**: Postgres views named `<schema>.pv_*`, owned and versioned by the owning module. They are documented as stable in the module's `doc.go`. Only `reports` and the owning module may query them in SQL. |
| ARCH-MOD-5 | Cross-module reactions (for example, an advisory changes and a decision is re-evaluated) go through the **jobs queue** or an explicit `Service` call. There are no database triggers that cross schemas, and no in-memory event bus for durable work. |
| ARCH-MOD-6 | The `api` module translates HTTP to service calls and back, and does authentication, authorization and auditing. Business rules MUST NOT live in handlers. |
| ARCH-MOD-7 | Adding a module, or moving responsibility between modules, needs an ADR and an update to DESIGN §4.3. |

## 5. Interfaces, schemas and compatibility

| ID | Rule |
|---|---|
| ARCH-API-1 | **Spec first.** The public API is defined in `api/openapi.yaml`. Snapshots and events are defined in `api/schemas/*.json` (JSON Schema). Go types and server and client stubs are generated from them. Change the spec, regenerate, then implement. |
| ARCH-API-2 | Generated code is committed. `make generate` reproduces it exactly, and CI fails on a diff. |
| ARCH-API-3 | The public API is versioned by path (`/v1`). Within a version, changes are **additive only**: new optional fields, new endpoints, new enum values that clients are documented to tolerate. Removing or renaming fields, changing types or changing meaning requires `/v2`. |
| ARCH-API-4 | Snapshots and events carry a `schema` field (`airlock.snapshot/v1`, `airlock.events/v1`). Both planes MUST accept the current version and the previous one (**N-1 skew**), from M4 onwards. The promise is narrow: the system is deployed as one, and adjacent versions work together only for the minutes of a rolling upgrade or a rollback, not as a supported long-term mix. `make compat` tests it against the previous milestone (ARCH-TEST-5). |
| ARCH-API-5 | Readers of inter-plane messages MUST ignore unknown fields and tolerate unknown enum values, by degrading safely. Public API request bodies are decoded strictly: unknown fields are rejected. |
| ARCH-API-6 | A field name, once released, is never reused with a different meaning. |
| ARCH-API-7 | Errors are returned as RFC 9457 `application/problem+json`, with a stable machine-readable `type` per error kind. |
| ARCH-API-8 | List endpoints are paginated (cursor-based) from their first version. |
| ARCH-API-9 | Messages that package clients see, such as 401 and 403 bodies, are part of the product. They MUST name the reason, a decision or request ID, and a next step (a URL or command). |

## 6. Data and persistence

| ID | Rule |
|---|---|
| ARCH-DATA-1 | The control plane's only stateful dependency is PostgreSQL, and that includes the job queue. A new datastore or broker needs an ADR (see ADR-4). |
| ARCH-DATA-2 | Migrations are SQL, forward-only, numbered, and live in `migrations/`. **A migration that has been merged to `main` is never edited.** Fixes are new migrations. |
| ARCH-DATA-3 | Migrations MUST be safe online. Use expand/contract: add a nullable column → backfill in a job → enforce the constraint in a later migration. No long table locks on ledger tables. |
| ARCH-DATA-4 | **Facts are append-only.** Usage events, decision events, advisories (as versions), evidence and audit log rows are never updated in place. Only the retention and archive sweep may remove them (DESIGN §9.1). |
| ARCH-DATA-5 | **Derived data is rebuildable.** Every derived table (summaries, manifests, findings, rollups) has a documented rebuild path: a job or a `airlockctl ... rebuild` command. Tests prove the rebuild produces the same result as incremental maintenance. |
| ARCH-DATA-6 | Times are stored as `timestamptz` in UTC. IDs are ULIDs: stored as `uuid` in the database, and shown in the API with a type prefix (`prj_`, `bld_`, `edg_`, `tok_`, `dec_`, `evt_`). |
| ARCH-DATA-7 | Package identity is a canonical package URL (`git-pkgs/purl`), normalized once at ingestion. Code MUST NOT compare raw names or versions without the ecosystem's normalization. |
| ARCH-DATA-8 | Data-plane local state lives under one data directory (`--data-dir`). Every write is atomic: write to a temporary file, fsync, rename, fsync the directory. A crash MUST NOT leave a partially written snapshot or engine config. |
| ARCH-DATA-9 | Retention is configuration. Code MUST NOT hard-code retention limits or delete facts outside the archive sweep. |

## 7. Background work, time and policy

| ID | Rule |
|---|---|
| ARCH-ASYNC-1 | Durable background work runs as **jobs** in the jobs queue. Handlers are idempotent and keyed, and assume at-least-once delivery. A goroutine fired off with no persistence MUST NOT do work whose loss would be a bug. |
| ARCH-ASYNC-2 | Periodic schedulers run on one replica at a time, using a Postgres advisory-lock leader. Any replica may run jobs. |
| ARCH-ASYNC-3 | Every job kind declares its retry policy, timeout and dead-letter behaviour. Failed jobs are visible in `airlockctl status`. |
| ARCH-TIME-1 | Domain logic MUST take time from an injected clock. Calls to `time.Now()` are allowed only in `cmd/` wiring and the clock implementation. Policy, cooldown, expiry and retention are all tested with a fake clock. |
| ARCH-POL-1 | Enforcement code (edge gateway, admission, the engine config renderer) **consumes decisions and compiled rules** from the snapshot. It MUST NOT contain policy logic of its own, such as hard-coded package names or severity thresholds. |
| ARCH-POL-2 | Every decision state change is written by the `policy` module as a `decision_events` row, recording its cause and evidence. No other code writes decisions. |
| ARCH-POL-3 | Every rule supports `monitor` mode. A new kind of blocking behaviour ships in monitor mode first (ROADMAP operating rule 3). |
| ARCH-POL-4 | A refusal is always explainable. `airlockctl why <purl@version>` MUST be able to reconstruct the decision, the rules, the evidence and the snapshot revision that produced any 401 or 403. |

## 8. Failure, security and observability

### Failure behaviour

| ID | Rule |
|---|---|
| ARCH-FAIL-1 | Every outbound call (to the engine, the control plane, OSV, Forgejo or a scanner) has an explicit timeout and a documented failure behaviour, listed in the calling package's `doc.go`. |
| ARCH-FAIL-2 | In enforce paths, the default on failure is **closed**: refuse, and explain. Failing open is allowed only as an explicit, named configuration option, and it is logged at `WARN` on every use. |
| ARCH-FAIL-3 | Retries use bounded exponential backoff with jitter. Retrying is never unbounded. |

### Security

| ID | Rule |
|---|---|
| ARCH-SEC-1 | Authentication happens at the process edge: the gateway for package clients, the `api` module for API callers. Internal code receives an already-resolved principal. |
| ARCH-SEC-2 | Snapshot signing keys exist only in the control plane. The data plane holds only public keys and verifies every snapshot before using it. |
| ARCH-SEC-3 | Internal endpoints (`/_airlock/*`, the engine's `/_internal`, `/ui`, `/api`) are bound to loopback or blocked at the gateway. The gateway uses a path **allowlist** toward the engine, not a denylist. The client listener also answers Airlock's own build endpoints, `/airlock/v1/*`, itself; they are never forwarded to the engine (ADR-0016). |
| ARCH-SEC-4 | Outbound URLs come only from configuration or from validated registry data. Code MUST NOT fetch a URL supplied by a client. |
| ARCH-SEC-5 | Every request body and upload has a maximum size. Every parser of external input (identity strings, package paths, SBOMs, lockfiles, advisories) has a fuzz test. |
| ARCH-SEC-6 | Every control-plane mutation writes an `audit.log` row recording the actor. The audit log is separate from application logs. |

### Observability

| ID | Rule |
|---|---|
| ARCH-OBS-1 | Every binary exposes `/healthz` (liveness), `/readyz` (readiness: dependencies reachable, snapshot loaded) and `/metrics` (Prometheus). |
| ARCH-OBS-2 | Metric labels come from closed, small sets only: ecosystem, outcome, kind. Package URLs, project names, identities, IPs and request IDs MUST NOT be metric labels. |
| ARCH-OBS-3 | A request or job ID flows through logs, events and outbound calls, so one package fetch can be traced from the edge to the ledger. |

## 9. Testing architecture

| ID | Rule |
|---|---|
| ARCH-TEST-1 | Each milestone's exit criteria (ROADMAP) are automated as e2e scenarios in `test/e2e/` and run in CI. A milestone is not done until they pass. |
| ARCH-TEST-2 | PR CI MUST NOT depend on public registries. It uses `test/fixtureregistry`, a Go server that serves static fixture packages for the day-one protocols: npm packuments and tarballs, the PyPI simple index, the Go module proxy, the Cargo sparse index and RubyGems compact index. It supports controllable publish times and malicious fixtures. A nightly job also runs the suite against real registries. |
| ARCH-TEST-3 | The engine contract suite (`third_party/engine/contract`) pins how Airlock depends on engine behaviour: the scanner contract, reload, access-log fields, denylist and cooldown effects, and the URL rewrite that preserves credentials. It runs on every engine version change. |
| ARCH-TEST-4 | Control-plane code is tested against real PostgreSQL, never a mock database. |
| ARCH-TEST-5 | Cross-plane compatibility tests run the current edge against the previous control plane, and the reverse (from M4). |
| ARCH-TEST-6 | Each milestone has an acceptance demo, `demo/mN.sh` (ROADMAP operating rule 9, `demo/README.md`). It exercises the milestone through real interfaces only, checks every claim it makes, and runs in CI on fixtures. Demos of earlier milestones are kept passing. |

## 10. Configuration

| ID | Rule |
|---|---|
| ARCH-CFG-1 | Each binary reads one YAML file, with `AIRLOCK_*` environment overrides. The configuration is fully validated at startup, and the binary refuses to start on any error. |
| ARCH-CFG-2 | Defaults are safe: fail closed, anonymous access off, monitor mode for new rules, retention set to keep. |
| ARCH-CFG-3 | Every configuration key is documented in `docs/configuration.md` in the same PR that adds it. |
| ARCH-CFG-4 | Runtime reconfiguration happens only through designed paths: snapshots for the edge, the API for the control plane. There is no ad-hoc file watching. |

## 11. Ecosystems

| ID | Rule |
|---|---|
| ARCH-ECO-1 | Each supported ecosystem has: a classifier, an identity mechanism, a fixture in `test/fixtureregistry`, e2e coverage, OSV matching verification, and a row in `docs/ecosystems.md`. Missing any one of these means "not supported". |
| ARCH-ECO-2 | Ecosystem-specific code lives in one package per ecosystem inside each subsystem that needs it (for example `internal/edge/classify/npm`), behind a common interface. Shared code MUST NOT contain `switch ecosystem` statements, except in a registry that maps names to implementations. |

## 12. Changing the architecture

| ID | Rule |
|---|---|
| ARCH-ADR-1 | Write an ADR in `docs/adr/NNNN-short-title.md` (context, decision, alternatives, consequences) before: adding a datastore, broker or external service; adding a module or binary; adding or changing an inter-plane channel or schema major version; changing the engine integration approach; or breaking any MUST rule in this document. |
| ARCH-ADR-2 | An accepted ADR updates DESIGN.md and this document in the same PR. ADRs are never edited after acceptance. They are superseded by new ADRs. |
| ARCH-ADR-3 | ADR-0001 to ADR-0014 live in `docs/adr/` and are summarized in DESIGN §13. Keep the summary table in step when adding an ADR. |
