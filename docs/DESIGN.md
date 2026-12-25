# Airlock: Design

| | |
|---|---|
| Status | Draft v0.2 (PRD §12 decisions D1–D6 applied) |
| Date | 2026-12-21 |
| Companion docs | [PRD.md](PRD.md), [ROADMAP.md](ROADMAP.md) |

This document describes how Airlock meets the [PRD](PRD.md). It covers the system shape, the components, the data model, the key flows, the interfaces, and the decisions with their alternatives. Requirement IDs (`FR-x.y`, `NFR-n`) refer to the PRD.

---

## 1. Design principles

1. **Compose the engine; don't fork it.** The git-pkgs proxy (the "engine") owns registry protocols, caching, integrity, cooldown, the denylist and the scan gate. Airlock drives it through configuration, its HTTP contracts and its logs, and adds what it lacks. Gaps are closed by upstream contributions first, and a minimal pinned patch set second.
2. **The data plane never waits on the control plane.** Every request-time decision is made from local state, a signed policy snapshot. The control plane computes, the data plane enforces.
3. **Decisions are data.** A decision is a durable record with state, reasons, evidence and validity. Rules produce decisions; enforcement consumes them. This is what makes asynchronous policy, audit and "why was this blocked?" possible.
4. **Everything is attributable.** No anonymous fetches. Every event carries an identity.
5. **Append-only facts, derived views.** Usage events, advisories and evaluator results are immutable facts. Findings, SBOMs, dashboards and reports are derived from them and can be recomputed.
6. **Monitor before enforce.** Every policy rule can run in monitor mode. Rollout is observe, then warn, then enforce.
7. **Always working.** Each component degrades gracefully. Every milestone ships something runnable end to end ([ROADMAP.md](ROADMAP.md)).

---

## 2. Prior art and lessons

| Product | What it does | Lesson for Airlock |
|---|---|---|
| **Sonatype Nexus Repository Firewall** | Quarantines components that violate policy at the proxy repository. Releases them through waivers, or automatically when the violation clears. Waiver workflow with expiry alerts and webhooks. | Quarantine needs both **auto-release** (the condition cleared) and **waivers** (a human override). Both are first-class with expiry. Notify before a waiver expires. |
| **JFrog Curation + Artifactory build-info** | Policies per remote repository or package type. Waivers per package version × repository, shared across requesters, 1–365 days or permanent. Pass-through traffic is not evaluated. Build-info records each build's dependencies, exportable as SBOM. | Key waivers on (version, scope), not on the requester, and deduplicate requests. **Build-level dependency recording** is a proven pattern: Airlock derives it from traffic plus declared SBOMs instead of a client plugin. Never leave an unevaluated pass-through path. |
| **Cloudsmith Enterprise Policy Manager** | Policy as code in OPA/Rego. Distinguishes **index-applicable** policies (evaluated against registry metadata; cooldown is one) from **package-applicable** policies (need the artifact in hand). | Airlock's split is the same: **metadata-time** enforcement (hide versions) and **artifact-time** enforcement (admit or refuse bytes). Rules declare which they need. |
| **Socket Firewall (registry mode)** | A self-hosted registry proxy that checks each package with Socket's API. Defaults to `fail_open: true`. Sits behind Artifactory/Nexus for caching. | The fail mode must be an explicit, visible configuration with a safe default (closed in enforce mode). A remote API on the hot path is a liability, so Airlock evaluates locally from snapshots. |
| **Harbor** | Proxy-cache projects. Trivy scan on push. "Prevent vulnerable images from running" blocks pulls above a severity. Robot accounts for CI. Audit log of pulls. | Robot (service) accounts for CI are standard and expected. Severity-threshold pull blocking is a common and simple first rule. |
| **OWASP Dependency-Track** | SBOM-driven continuous analysis with a policy engine, many advisory sources, and VEX. | Airlock should not rebuild Dependency-Track's portfolio analytics. It should **feed** it (push SBOMs per project/build) and ingest its findings. Native analysis covers OSV matching and the ledger joins only Airlock can do. |
| **GUAC (OpenSSF)** | Aggregates SBOMs, SLSA attestations, OSV and Scorecard into a graph with a GraphQL API. | A good future consumer of Airlock exports. The usage ledger is the "who used what" edge GUAC lacks. |
| **OpenSSF malicious-packages, via OSV `MAL-` IDs** | Open malicious-package reports in OSV format. Used by open-source proxies (pkggate, DevGuard) and by commercial ones. | Cheap, high-value deny source. But **withdrawals happen** (157 retracted in 2026), so ingest modifications and withdrawals, and make revocations reversible. |
| **git-pkgs proxy (the engine)** | Caching for 25+ ecosystems; cooldown and profiles; a denylist with VERS ranges and reasons; a block/monitor scanner contract with signed fetch URLs; hosted packages; private routes; project inventory from SBOMs; JSONL access log; Postgres/S3 support; SIGHUP reload. | Most of Airlock's data plane already exists. Missing pieces: inbound identity, durable attribution, pending/approval states, continuous re-evaluation, and the control-plane split. |

---

## 3. System overview

```
                         ┌──────────────────────── CONTROL PLANE ────────────────────────┐
  humans / CI / tools    │                                                                │
  ───────────────────►   │  airlock-cp  (Go, one binary, modular)                         │
   airlockctl, web UI,   │   ├─ api        REST/JSON (OpenAPI), authn/z, audit            │
   webhooks, exports     │   ├─ identity   orgs, projects, principals, tokens, builds     │
                         │   ├─ ledger     usage-event ingest, queries, retention         │
                         │   ├─ policy     rules, decisions, evaluators, waivers,         │
                         │   │             approvals, snapshot compiler                   │
                         │   ├─ vuln       OSV ingest, matching, findings, VEX            │
                         │   ├─ sbom       build/project SBOM assembly, declared SBOMs    │
                         │   ├─ connectors Forgejo, Dependency-Track, webhooks, scanners  │
                         │   └─ jobs       durable job queue (Postgres)                   │
                         │            │                                                   │
                         │        PostgreSQL                                              │
                         └────────────┼──────────────────────────────▲────────────────────┘
                                      │ signed policy snapshots      │ usage events, admission
                                      │ (pull, ETag)                 │ notices (batched, spooled)
                         ┌────────────▼──────────────────────────────┴────────────────────┐
                         │                          DATA PLANE (per node)                  │
  package clients        │  airlock-edge (Go)                                             │
  npm/pip/go/mvn/cargo   │   ├─ gateway    TLS, authn, identity → attribution header,     │
  docker ...             │   │             identity-aware checks, request classification  │
  ──── creds ───────────►│   ├─ admission  engine "scanner" endpoint: local decision      │
                         │   ├─ sync       snapshot pull, verify, render engine config,   │
                         │   │             reload engine                                  │
                         │   └─ shipper    tail engine access log, join, spool, ship      │
                         │            │ HTTP (loopback/pod network)                        │
                         │  engine: git-pkgs/proxy (pinned release)                       │
                         │   cache · cooldown · denylist · scan gate · routes · hosted    │
                         │            │                                                   │
                         │   cache storage (FS/S3) + engine DB (SQLite/Postgres)          │
                         └────────────┼───────────────────────────────────────────────────┘
                                      ▼
                    public registries · Forgejo package registry (first-party)
```

**Binaries (all Go):**

| Binary | Plane | Role |
|---|---|---|
| `airlock-cp` | control | API server and background workers. One binary; modules are internal packages. Scale-out by running replicas with roles (`--role=api,workers`). |
| `airlock-edge` | data | Sits next to one engine instance. Front door for clients, admission endpoint for the engine, config sync, event shipping. |
| `airlockctl` | client | CLI and text dashboards. A pure client of the `airlock-cp` API. |
| engine | data | `git-pkgs/proxy`, upstream container image pinned by digest. Not built by Airlock unless a patch is carried (§11). |

**Plane boundary rules:**

- The data plane holds no authoritative state. Its local state (snapshot, spool, engine cache) is either derivable from the control plane or flushed to it.
- The control plane never sits on the synchronous request path of a package client.
- The planes communicate over exactly two channels:
  - **snapshots** (control plane → data plane, pulled)
  - **events** (data plane → control plane, pushed with a durable spool)

  Both are versioned schemas (§8).
- Exception: async evaluators in the control plane may read artifact bytes from the data plane through signed, short-lived URLs (§6.4). This is an off-path read, not a request-path dependency.

---

## 4. Components

### 4.1 Engine (git-pkgs/proxy)

Used features and how Airlock drives them:

| Engine feature | Airlock use |
|---|---|
| Ecosystem handlers, cache, integrity | As is. |
| `cooldown` (default, per ecosystem, per package, patterns, exemptions) | Rendered from policy time rules. Exemptions come from waivers. |
| `denylist` (exact PURLs, VERS ranges, reasons; hides versions from npm/PyPI/Cargo metadata; 403 on artifacts, including cached ones) | The **enforcement vector for `denied` and `pending` decisions** and for revocation. Rendered from the snapshot. The reason carries the decision ID and a help URL. |
| `scanning` (block/monitor scanners, signed fetch URL, pre-cache) | `airlock-edge` registers itself as a **block-mode scanner**: this is admission on first fetch (§6.2). Third-party artifact scanners are configured alongside it. |
| `upstream.*_routes`, `upstream.repositories`, `allow_private_hosts`, `upstream.auth` | First-party namespaces route to Forgejo (§6.6). |
| Access log (JSONL) | Source of served-request facts, joined with the edge's identity records (§6.1). |
| `/api/projects` SBOM inventory | Not used as the system of record. Airlock's ledger replaces it. It may be fed for the engine's UI. |
| Mirror API | Cache pre-warming (FR-1.6). |
| `proxy reload` / SIGHUP | Applies rendered config without a restart. |
| Postgres + S3 backends | For HA data-plane deployments. |

Engine configuration is **generated** by `airlock-edge` from a base file (operator-owned: storage, upstreams, auth) merged with the snapshot-derived sections (denylist, cooldown, scanners, routes). The engine is never hand-edited in a managed deployment.

### 4.2 airlock-edge

The edge runs as a sidecar to the engine, in the same pod or host. Its subsystems:

**gateway**

- An HTTP reverse proxy (`net/http/httputil`) in front of the engine. It terminates TLS, or sits behind an ingress.
- Extracts the identity from every request (§5) and rejects requests that carry none (FR-2.1). In v1, identities are asserted, not verified.
- Strips client credentials and any client-sent `X-Airlock-*` headers, and adds `X-Airlock-Principal` and `X-Airlock-Request` (ULID) before forwarding. In the asserted stage the principal is the identity string (`anonymous:` for admitted anonymous requests); it becomes an opaque principal ID once projects are registered (M2).
- Admits only GET and HEAD, on an allowlist of ecosystem path prefixes (ARCH-SEC-3).
- **Classifies** the request as metadata, artifact or other, with ecosystem, package URL, version and filename where derivable. Classifiers are per ecosystem and start with the day-one set: Go, Cargo, PyPI, RubyGems and npm. They are table-driven, with conformance tests.
- Applies **identity-aware checks** for artifact requests, which the engine cannot do. In v1 these are the rollout allow-anonymous switch and the optional "registered projects only" check. Per-project rules (FR-4.12) come later.
- Rewrites the Cargo `config.json` to add `auth-required: true`, so Cargo sends its identity (§5.2).
- Writes an **edge record** per request: request ID, principal, classification, status, bytes, duration.

**admission**

- Implements the engine's scanner HTTP contract at `POST /_airlock/admission` (loopback only).
- Evaluates real-time rules against the local snapshot (§6.2) and returns `allowed` / `reason`.
- Emits an admission notice event so the control plane can start async evaluation for `pending` and `unknown` versions.

**sync**

- Pulls `GET /v1/dataplane/snapshot` with `If-None-Match`, using a long poll or a 10 s interval.
- Verifies the ed25519 signature. Rejects snapshots that are older or unsigned.
- Renders the engine config, validates it with the engine's own `--check` or config compare, writes it atomically, and runs `proxy reload`.
- Keeps the last good snapshot on disk, so it can start with the control plane down (NFR-2).
- *As built in M2* (`internal/edge/snapsync`, not `sync`, which would shadow the standard library): polls every 10 s (`snapshot.interval`) with `If-None-Match`, verifies, refuses older revisions and same-revision changes, and keeps the envelope atomically at `snapshot.path`. There is nothing to render into the engine yet. Before the edge has ever had a snapshot, nothing in it applies: `requireRegisteredProject` is off by default, and no edge has been told otherwise. The gateway refuses an unregistered project with 403 `unregistered_project`, naming the project and `airlockctl project create`.

**shipper**

- Tails the engine access log and joins engine records to edge records on the request ID, which the gateway sends as `X-Request-Id` and the engine logs as its `request_id` (§11, U2). A request with `upstream` records was a cache miss. A record whose engine line has not arrived within 5 s ships with `cache: unknown`.
- Produces **usage events** for the artifacts the gateway forwarded (metadata requests are summarized later, as `usage.metadata.rollup`). The event ID is the request ID, a ULID, so the control plane can deduplicate.
- Appends events to a local **spool**: segmented append-only JSON-lines files with fsync, at most 500 events per segment, sealed within 1 s. Each sealed segment is shipped to `POST /v1/dataplane/events` as one batch, oldest first, and removed only after a 200. Failures are retried with backoff (1 s to 30 s), so a control-plane outage loses nothing.
- Never blocks the request path: a full in-memory queue or a full spool (`spool.max_bytes`) drops events and counts them. Events still waiting for their join, or not yet flushed (200 ms), are lost if the process dies; a clean shutdown spools them.

### 4.3 airlock-cp

A modular monolith: one binary, internal packages per domain, one Postgres database with a schema per module. Modules communicate through Go interfaces and the job queue, never by reaching into each other's tables. This keeps a later split into services possible and keeps agent-made changes local.

| Module | Responsibilities |
|---|---|
| `api` | HTTP server, OpenAPI-first handlers (generated server stubs), authn (OIDC for humans, tokens for automation), RBAC, audit log. |
| `identity` | Orgs, projects, builds (auto-created from asserted identities), and edge principals. Later: token issuance and rotation, build tokens, CI OIDC exchange and personal identities. |
| `ledger` | Event ingest (idempotent), partitioned `usage_events`, rollups (`usage_daily`), queries ("who used X"), retention and archive. |
| `catalog` | Canonical package/version/artifact records keyed by package URL and digest, enriched with license, publish time, repository URL and first-party flag (via `git-pkgs/enrichment` and `git-pkgs/registries`). |
| `policy` | Policy documents, rule compilation (CEL), decision computation, evaluator orchestration, waivers, approvals, re-evaluation triggers, and the snapshot compiler and signer. |
| `vuln` | OSV ingest (bulk plus incremental), advisory store, matching (`git-pkgs/vers`), findings, VEX, external findings ingest. |
| `sbom` | Assembles CycloneDX/SPDX for builds and projects (`git-pkgs/sbom`), parses declared SBOMs and lockfiles (`git-pkgs/manifests`), reconciliation. |
| `connectors` | Forgejo (webhooks in, API out, via `git-pkgs/forge`), Dependency-Track (push SBOM, pull findings), outbound webhooks, external evaluators. |
| `jobs` | Durable Postgres-backed queue (`SELECT … FOR UPDATE SKIP LOCKED`) with retries, scheduling and idempotency keys. No extra infrastructure in v1. |
| `reports` | Read models for dashboards. Export jobs (CSV/JSONL, later Parquet). |

*As built in M3 (jobs):* `internal/cp/jobs` (migration 0009). A job kind declares its timeout, attempts and backoff (doubling, capped at an hour). A claim is a lease of the longest timeout plus a minute; `attempts` fences it, so a worker whose lease expired cannot complete a job another has claimed again. A worker that shuts down mid-job releases its claim (attempts unchanged), so a restart does not leave the job waiting out the lease. A keyed job is queued at most once: enqueueing it again refreshes its payload, and if it is running, it runs once more afterwards, so a change mid-run is not missed. Succeeded jobs are deleted (queue rows are work in progress, not facts). A job out of attempts stays as `dead` and is counted in `airlockctl status`; retrying dead jobs is not built yet. Periodic kinds are enqueued by whichever replica wins a transaction-scoped advisory lock on each poll, from `jobs.schedules`. Modules enqueue in their own transaction (`jobs.Queue.Enqueue`).

### 4.4 airlockctl

A Cobra CLI. Every command is a thin call to the API, rendering with `--output=table|json|csv`. The text dashboards (`airlockctl status`, `top`, `pending`, `project show`, `build show`, `package show`, `vulns`) are the first control-plane UI (FR-9.1). The web UI (FR-9.4) reuses the same API read models.

### 4.5 Web UI (later)

Server-rendered Go `html/template` plus htmx, embedded in `airlock-cp` with `//go:embed`. There is no JS build chain, which keeps the codebase all Go and agent-friendly. It is read-only first, then approvals and waivers.

**Planned for M9b (ADR-0020):** served under `/ui/` and built as an API client (ARCH-PLANE-5): each page is rendered from `/v1` calls made in-process as the signed-in user. People sign in with local accounts (users file, bcrypt) and get session tokens; OIDC comes later as another way to get the same session. No JavaScript until a page needs htmx.

**As built in M9b (shell):** `internal/cp/web` serves `/ui/` (and `/` redirects there). The API client is the generated one over an in-process transport that calls the `/v1` handler directly, so a page sees exactly what the person's roles allow and every refusal is the API's own message. The cookie `airlock_session` (Path `/ui/`, Secure, HttpOnly, SameSite=Strict) holds the session token; the CSRF token is an HMAC of it, checked on every POST. Pages are buffered before writing and served with a strict Content-Security-Policy (no scripts). Report tables are rendered generically from the report's columns.

**As built in M9b (pages):** read-only pages for FR-9.4: the pending queue (`/ui/pending`), projects and each project's versions and builds (`/ui/projects/…`), a package's decision, matches, history, users and findings (`/ui/package?purl=…`), findings with filters (`/ui/findings`), and every report in the catalog with its parameters as a form (`/ui/reports/…`). Each is one to three `/v1` calls; lists page with the API's cursors.

**As built in M9b (actions):** FR-9.5's forms post to `/ui/approvals/decide`, `/ui/approvals/request`, `/ui/waivers` and `/ui/waivers/{id}/revoke`, each a `/v1` call with `by` set to the signed-in name. Forms are shown only to people whose roles allow them (an approver of the request's group, a developer to ask, a policy admin to waive), but the API's checks decide: a refusal is shown with its reason and a link back. Success redirects to the form's page with what was done; the redirect stays under `/ui/`.

---

## 5. Identity and attribution

Identity is introduced in two stages (PRD §12, D6). Both stages use **the same wire format**, so moving from one to the other changes only what the edge checks and what secret CI holds. Package-manager configuration keeps its shape.

### 5.1 Stage 1: asserted identity (v1)

The client **names** itself, and the edge records that name without verifying a secret.

- **Identity grammar:** `<project>[~<build>]`, for example `payments-api` or `payments-api~build-0123`.
  - `project`: a lowercase project path. In URL userinfo, `/` is written `%2F`, as in `team-a%2Fpayments-api`.
  - `build`: any CI run identifier, for example `${CI_RUN_ID}`.
  - `~` is URL-safe and appears in neither part.
- **Where the name goes:** the basic-auth **username**, or the bearer token value for clients that only send tokens (Cargo, and npm when configured with `_authToken`). The password, if any, is ignored in this stage. By convention it is `x`.
- **Projects and builds are implicit.** The first event naming a new project creates it *observed* (no `registered_at`); `airlockctl project create` registers it, keeping its ID. The first event naming a new `<project>~<build>` creates the build record. A CI job attaches metadata such as commit, branch and pipeline URL, before or after, through the edge (`airlockctl ci begin|end`, `PUT /airlock/v1/build`; FR-2.6, ADR-0016).
- **Recorded with every event:** asserted identity, source IP and user agent. The control plane flags an identity seen from an unexpected network, or a build seen from many IPs.
- **Strictness options:**
  - `identity.requireRegisteredProject`: rejects names of unregistered projects, which catches typos. The snapshot carries the list of registered projects.
  - `identity.allowAnonymous`: a rollout flag that records identity-less requests as `anonymous`.
  - *As built in M2:* `requireRegisteredProject` is an org setting in the control plane (`identity.orgs`, `PATCH /v1/settings`, `airlockctl settings set require-registered-project on`), because it must reach every edge. `allowAnonymous` is edge configuration (`identity.allow_anonymous`).

**Accepted risk:** anyone who can reach the edge can claim any project. With org-wide policy (D1), this can misattribute usage but cannot obtain packages that would otherwise be refused. The mitigation is network restriction to CI runners (PRD NFR-5).

### 5.2 Getting the identity onto the wire (day-one ecosystems)

The edge's public URL is `https://airlock.example` below. The engine's `base_url` is set to the same URL, so artifact URLs the engine writes into metadata stay on the same host. Clients then send the same credentials for artifact downloads.

| Ecosystem | Client configuration (CI) | Credential form seen by the edge | Notes |
|---|---|---|---|
| npm (npm/pnpm/yarn) | `.npmrc`: `registry=https://airlock.example/npm/` and `//airlock.example/npm/:_authToken=payments-api~${RUN}` | `Authorization: Bearer <identity>` | npm sends the token for tarball URLs under the same path prefix, which the engine's rewrite guarantees. |
| PyPI (pip/uv/poetry) | `PIP_INDEX_URL=https://payments-api~${RUN}:x@airlock.example/pypi/simple/` | Basic | pip reuses credentials per host for file downloads. Use `index-url`, never `extra-index-url`, to avoid public fallback. |
| Go | `GOPROXY=https://airlock.example/go` (**no** `,direct`) and `.netrc` (or the file `NETRC` names): `machine airlock.example login payments-api~${RUN} password x` | Basic | Omitting `,direct` and setting `GONOSUMDB`/`GOPRIVATE` only for first-party modules prevents bypass. The engine also serves the checksum DB. Go sends credentials **only over HTTPS**, and the `.netrc` `machine` must include any non-443 port, so the edge always serves TLS, also in development. |
| Cargo | `.cargo/config.toml`: `[source.crates-io] replace-with = "airlock"`, `[source.airlock] registry = "sparse+https://airlock.example/cargo/"`, `[registries.airlock] index = "sparse+https://airlock.example/cargo/"`, `[registry] global-credential-providers = ["cargo:token"]`, plus `CARGO_REGISTRIES_AIRLOCK_TOKEN=payments-api~${RUN}` | `Authorization: <identity>` | Cargo sends the token only if the registry's `config.json` sets `auth-required: true`. The edge adds that field (§4.2), or the engine does once U5 lands. Cargo first fetches `config.json` without a token and retries after the edge's 401. |
| RubyGems (Bundler) | `bundle config set --global mirror.https://rubygems.org https://airlock.example/gem` and `bundle config set --global https://airlock.example/gem/ payments-api~${RUN}:x` | Basic | Gemfiles keep `source "https://rubygems.org"`. Bundler sends the mirror's credentials for gem downloads on the same host. |

Observed client behaviour, including what each client sends on artifact downloads, is recorded in [ecosystems.md](ecosystems.md).

`airlockctl setup <ecosystem> --project P [--build B]` prints these snippets. `airlockctl ci env` applies them for a CI job without touching the repository: it writes the few files the clients need (an npmrc, a netrc, a Bundler config, and a marked block in Cargo's `config.toml`, the only place Cargo reads source replacement) and prints variables that point the clients at them, for `$GITHUB_ENV`. In Forgejo or GitHub Actions the project defaults to the repository and the build to the run. [ci.md](ci.md) has the details; `deploy/examples/forgejo-actions/` has a workflow.

### 5.3 Stage 2: verified identity (later; FR-2.7)

- **Tokens:** `alk_<kind>_<random>`, stored as SHA-256 hashes and scoped to kind, project and expiry. Tokens go in the **password** field (basic auth) or **replace** the identity in the bearer/token field. The edge derives the identity from the token, and a mismatched asserted name is rejected.
- **Build tokens:** short-lived, stateless ed25519 JWS tokens minted by `POST /v1/builds` with a project token, or by CI OIDC exchange (`POST /v1/token/exchange`, in the style of PyPI trusted publishing). The edge verifies them offline with the public key in the snapshot.
- **Rollout:** per project, `identity.mode: asserted | verified`. Then an org-wide switch makes verified mandatory. This stage must ship **before** per-project policy (FR-4.12).
- **Personal identities** for laptops (FR-2.8) reuse this machinery with an `airlockctl login` OIDC flow.

### 5.4 Principals (final model)

| Kind | Example | Stage |
|---|---|---|
| `project` | `team-a/payments-api` | 1 (asserted), 2 (token) |
| `build` | `team-a/payments-api~build-0123` | 1 (asserted), 2 (build token) |
| `edge` | `edge-us-1` | 1. Edges always authenticate to the control plane with an edge token, because the planes' channel is never unauthenticated. `airlockctl edge create` then `edge token` issue one (`alk_edge_` and 32 random bytes, base64url; stored as SHA-256). Issuing a new token leaves earlier ones valid, for rotation; revocation comes with token management. |
| `person` | `alice@example.org` | Later (laptops) |

---

## 6. Key flows

*As built, the request path (gateway, metadata, cached and first fetches, admission, what each client is told) is described end to end in [request-lifecycle.md](request-lifecycle.md).*

### 6.1 Artifact fetch, cache hit (the hot path)

```
client ──GET /npm/lodash/-/lodash-4.17.21.tgz (Bearer payments-api~build-0123)──► edge.gateway
  edge: parse asserted identity → project P, build B   (stage 2: verify token)
  edge: classify → pkg:npm/lodash@4.17.21, artifact
  edge: identity-aware checks (snapshot) → pass
  edge ──(X-Airlock-Principal, X-Airlock-Request)──► engine
  engine: denylist check → cache hit → stream (integrity verified)
  edge: record {req, P, B, purl, status, bytes}; shipper joins with the engine log line
  shipper → spool → control plane: UsageEvent{…, cache:"hit", decision:"allowed@rev42"}
```

The added cost is identity parsing (plus a hash lookup or signature check in stage 2), path classification (string operations) and one spool append. This is well within NFR-1.

### 6.2 First fetch of a version (admission)

1. The engine misses the cache, fetches upstream, stages the bytes, and calls the block-mode scanners concurrently: `airlock-edge/admission` plus any configured third-party scanners.
2. Admission looks the version up in the snapshot:
   - **`allowed`**: allow.
   - **`denied`**: deny, with the reason.
   - **`pending`**: should not normally occur, because pending versions are already on the denylist. Deny.
   - **`unknown`**: evaluate the real-time rules (CEL) against the facts in the request plus snapshot facts (advisories index, first-party namespaces, license data from the catalog when known):
     - Any enforce-mode deny rule fires: **deny**.
     - The policy has async requirements for this class of package: **deny** with `pending: evaluation requested (decision d_…); retry after …`, and emit an `AdmissionNotice`.
     - Otherwise: **allow** provisionally and emit an `AdmissionNotice`. The control plane records a durable decision.
3. The engine commits or deletes the staged bytes according to the combined verdict.

Third-party scanner verdicts are not directly visible to Airlock through the engine. To record them as evidence (FR-7.3), Airlock can act as a **fan-out proxy**: the edge's admission endpoint calls the configured scanners itself and returns the combined verdict. This is a mode toggle. The default is engine-native fan-out, with monitor findings scraped from the engine log. *As built (M7): there is no toggle; admission calls the scanners listed in `admission.scanners` itself, after its own checks allow (§7.6).*

**Limitations to note:**

- The engine's scanner contract carries no client identity. Admission is therefore org-scoped, and project-scoped rules are enforced at the gateway (§4.2).
- Admission only runs on a cache miss. Changes to already cached versions are enforced through the denylist (revocation, §6.5).

### 6.3 Metadata request

The edge authenticates, classifies and forwards. The engine applies cooldown and the denylist, which hides denied and pending versions in npm, PyPI and Cargo metadata today. Resolvers then pick the newest acceptable version. For **Go and RubyGems** (the other day-one ecosystems), cooldown still hides young versions. However, denied and pending versions remain visible and fail at artifact fetch with an explained 403 until the engine filters their metadata (§11, U6). The per-ecosystem matrix is tracked in `docs/ecosystems.md`, created in M2. Metadata requests become `usage_daily` aggregates, not individual events (FR-3.2).

### 6.4 Asynchronous evaluation (pending → decided)

```
AdmissionNotice / new upstream version / policy change / advisory change / waiver expiry
      │
      ▼
policy.Recompute(version)  ──► requirements = rules applicable to version
      │                         each requirement: satisfied | unsatisfied | failed | waiting(until)
      │                         missing evidence → enqueue evaluator jobs
      ▼
decision = combine(requirements, waivers)
      │   any enforce-deny             → denied
      │   all satisfied                → allowed (expires_at = min(evidence validity))
      │   else                         → pending (next_check_at = earliest waiting(until))
      ▼
decision changed? → bump snapshot revision → edges converge (≤ 60 s) → audit + webhook
```

**Evaluator kinds:**

| Kind | Mechanism | Example |
|---|---|---|
| `time` | *Not built (ADR-0017):* age is the engine's cooldown. Approvals and waivers lift it for what they cover. | |
| `scan` (M7) | A verdict from a named scanner, from admission fan-out on a first fetch, or a rescan through an edge-signed artifact link (§7.6). | Static analysis, malware sandbox, Trivy, Socket API, an in-house LLM reviewer. |
| `approval` | Creates an `ApprovalRequest`. Approvers act through the CLI, API or UI. Webhook notification. Deduplicated per (version, scope). | "New package never used before in org" requires a tech-lead approval. |
| `advisory` | Re-run on vuln module events. | "No critical CVE without a fix", "no `MAL-` match". |
| `provenance` | First-party: verifies the Forgejo webhook record matches the artifact digest. | First-party policy set. |

**Pre-evaluation (FR-4.11):** when the catalog learns of a new upstream version of a package already in the ledger, it creates the decision immediately, during the engine's cooldown window. By the time the version becomes visible, it is usually already `allowed` or `denied`, or its approval request is open (§7.5).

### 6.5 Revocation

When a decision moves to `denied`, the next snapshot includes it in the rendered `denylist`. The edge renders and runs `proxy reload`. The engine refuses the artifact with 403 even on a cache hit, and hides it in metadata. Cached bytes are kept, so reversal is instant. Target time to effect is ≤ 60 s (FR-4.5). The control plane also emits `decision.revoked`, listing the projects and builds that used the version (ledger join), so owners can act.

### 6.6 First-party packages via Forgejo

1. The operator declares first-party namespaces per ecosystem, for example `npm: "@acme/*"`, `pypi: "acme-*"`, `go: "git.acme.dev/*"`, `cargo: registry "acme"`, `gem: "acme-*"`.
2. The snapshot renders engine routes: `upstream.npm_routes`, `composer_routes`, `upstream.repositories` (Cargo, PyPI), and `allow_private_hosts`, with `upstream.auth` holding a Forgejo read token. Engine routes are never looked up publicly, which gives dependency-confusion protection (FR-1.5).
3. A Forgejo `package` webhook goes to `POST /v1/connectors/forgejo/webhook` (signature verified). The control plane records provenance: owner, repository, publisher, time and package version. It enriches this through the Forgejo API (linked repository, commit where the package type exposes it) and creates the decision under the first-party policy set.
4. First-party components are flagged in the catalog, SBOMs (`supplier`, Airlock properties) and reports.

**Day-one ecosystem coverage:**

| Ecosystem | Mechanism | Dependency-confusion safety |
|---|---|---|
| npm | Engine `npm_routes` for the scope, pointing at Forgejo's npm registry. | Engine route: the scope is never looked up publicly. |
| Cargo | Engine named repository `/repo/acme/cargo/` pointing at Forgejo's Cargo index. Crates declare `registry = "acme"`. | Cargo's named registries are explicit per dependency. |
| PyPI | Engine named repository for Forgejo's PyPI. pip does not support per-name routing, so a single index needs an **edge-level route**: the edge sends `/pypi/simple/acme-*` to the Forgejo-backed repository path. Alternatively, contribute prefix routes upstream (U5). | Edge or engine route, never public lookup. |
| Go | Forgejo serves Go modules. The edge routes `/go/git.acme.dev/...` to the engine's generic or Git path backed by Forgejo, or upstream adds a Go route (U5). `GONOSUMDB=git.acme.dev`. | Module paths under a domain the org owns cannot be squatted publicly. |
| RubyGems | Forgejo's RubyGems registry, with an edge-level route for configured gem names, or a Bundler `source "https://airlock.example/repo/acme/gem" do … end` block once the engine supports a named gem repository (U5). | Edge route, or an explicit Bundler source block. |

The choice per ecosystem is made and documented in M8 (`docs/ecosystems.md`).

### 6.7 Build SBOM

- **Observed set:** distinct (package URL, version, digest) from `usage_events` where `build_id = B`.
- **Declared set:** a lockfile or SBOM the CI job uploads to the edge (`airlockctl ci end`, `PUT /airlock/v1/build/declared`), which parses it and ships its components as `build.declared` events (ADR-0016). Build metadata (commit, branch, pipeline URL, start and end) arrives the same way, as `build.metadata`.
- **Merged SBOM:** components from both sets, each annotated with `airlock:observed`, `airlock:declared`, `airlock:decision`, `airlock:first-party` and `airlock:digest`.
- **Reconciliation report:**
  - **declared ∖ observed:** satisfied from a client cache, or fetched around Airlock (possible bypass). For Go, also modules `go.sum` lists whose packages this build did not import: Go downloads a module only when a build needs one of its packages.
  - **observed ∖ declared:** tooling fetched but not part of the product, or an incomplete lockfile.

  Reconciliation results surface in `airlockctl build show` and are exportable.

As built in M5: the control plane records `build.metadata` in `identity.build_metadata` (one row per build and field; the newest event that set a field wins, so `ci begin` and `ci end` can arrive in either order), and `build.declared` in `ledger.declared_files` and `ledger.declared_components`. A file is named by its build and SHA-256, its parts are idempotent, and the file itself is not kept. Declared versions are recorded in the catalog like fetched ones (with no artifact), so policy decides them and advisories match them; they are not usage, so they do not count in `usage_summary` or `airlockctl package users`. Reconciliation is computed when a build is read: `GET /v1/builds/{id}` gives `components` (fetched, each with `declared`), `declared_only` and `declared_files`. A build's vulnerability report and SBOM cover both sets; the project SBOM, like project usage, covers what was fetched.

`GET /v1/builds/{id}/sbom` and `GET /v1/projects/{p}/sbom?since=&until=` export the build's merged set, or the project's observed set (module `sbom`, `internal/cp/sbom/export`, with `git-pkgs/sbom`) as CycloneDX 1.6 or SPDX 2.3; the annotations are in docs/api.md. `airlock:digest` waits for the engine to report hashes (U1). `airlock:fetched-at` is read from the hot tier's raw events (the build's first fetch once they are archived). The encoder drops properties from SPDX, so the exporter adds them as SPDX package annotations.

### 6.8 Continuous vulnerability analysis

1. **Ingest:** OSV bulk per ecosystem on bootstrap, then incremental via OSV's `modified_id.csv`, every 15 minutes, using `git-pkgs/vulns` for fetching and normalisation. Withdrawn and modified advisories are upserted with history.
2. **Match:** for each changed advisory, find affected (package, version) in the catalog using its VERS ranges (`git-pkgs/vers`), then upsert `findings`. For each new catalog version, match against existing advisories.
3. **Propagate:** a finding change becomes a `finding.*` event and a policy re-evaluation (`advisory` evaluator). Ledger joins produce the affected projects and builds for notifications and reports.
4. **External findings:** VEX/VDR/SARIF/OSV JSON from scanners and Dependency-Track. Stored as `findings` with `source`. They never overwrite native findings; reports merge them by (advisory alias set, version).
5. **VEX:** statements per (advisory, package version range, scope), applied at report time and, optionally, in policy.

*As built in M3 (ingest):* `internal/cp/vuln` (migration 0010). The `vuln.sync` job runs every `vuln.sync_interval` (15 minutes) and syncs each ecosystem in turn: the first time from `all.zip`, then by `modified_id.csv` from the newest modification already read (the feed's watermark); more than 5000 changes behind, it bootstraps again. Advisories are parsed with `git-pkgs/vulns`; each stores its severity (CVSS where there is a vector, else the database's rating), aliases, the OSV record, and the package URLs it names, spelled as the edge's classifiers spell them. A newer version replaces the row, and the previous one moves to `vuln.advisory_history`; a withdrawal is such a version. A record that cannot be parsed is skipped and logged; one ecosystem failing does not stop the rest, and its error shows in `airlockctl status` with each feed's last sync. Status shows feed age as the last successful sync per ecosystem.

*As built in M3 (matching):* `internal/cp/vuln/match` (migration 0011). Three job kinds keep `vuln.findings` current: `vuln.match_advisory` (keyed by advisory, enqueued in the transaction that stores a new or changed advisory), `vuln.match_versions` (enqueued in the transaction where the catalog first records versions, through a hook the composition root gives the catalog store) and `vuln.match_all` (after a bootstrap). A version is affected per the OSV schema: listed, or inside a SEMVER/ECOSYSTEM interval (introduced at or before it, not fixed at or before it, not last_affected before it), comparing with `git-pkgs/vers` by the ecosystem's rules (Go versions without their `v`, as semver); GIT ranges are not used. Each job reconciles a scope (one advisory's findings, or some versions'): missing findings open (or reopen), findings no longer wanted resolve, with reason `withdrawn` or `not_affected`. Rows are never deleted. Matching transactions take a per-package advisory lock first, so a job for a changed advisory and one for a new version of its package take turns and neither acts on a stale view.

*As built in M3 (reports and webhooks):* `GET /v1/findings` and `GET /v1/advisories/{id}` (docs/api.md) read findings with their advisories; a project's or build's view takes its version IDs from the ledger. Outbound webhooks are `internal/cp/connectors/webhook`: matching, in its transaction, reads each changed finding in full and queues one `webhook.deliver` job per event, so an event goes out exactly when its change commits, and says what `GET /v1/findings` said at that moment. v1 has one endpoint (`webhooks.url`), two event types (`finding.created`, also for a reopened finding, and `finding.resolved`), no signing, and up to 10 attempts with backoff; see docs/webhooks.md.

*As built in M3 (aliases):* OSV often has one vulnerability under several IDs (RUSTSEC-2021-0003 and GHSA-43w2-9j62-hq99 both name CVE-2021-25900). Findings stay one per (advisory, version), and matching groups them (migration 0012): after each reconciliation it regroups the versions it considered, joining findings of one version whose advisories share an ID, their own or an alias, transitively; `group_id` is the oldest member's ID, so a group keeps its `fnd_` ID as advisories join. Reports and webhooks are per group (`vuln.Merge`): the advisory shown is the best open member's (most severe, then one with a summary, then a CVSS score, then the lowest ID), `also_known_as` has every other ID, and the group is open while any member is. Webhooks fire when a group opens or resolves, not when a member joins or leaves an open group. `GET /v1/advisories/{id}` also looks up aliases (a GIN index). Findings from before 0012 have no group; at startup the control plane enqueues `vuln.match_all` if any exist, which groups them and sends nothing. This is the grouping §6.8 step 4 anticipates for external findings ("merge by advisory alias set"). Known limit: when a new advisory links two groups that are both already open (and announced), they merge under the older one's ID and the younger ID gets no `finding.resolved`; a merge event is for M7's general event model.

---

## 7. Policy model

### 7.1 Policy document (YAML, versioned in git, applied via the API)

```yaml
apiVersion: airlock/v1
kind: Policy
metadata: { name: org-default }
spec:
  scope: { org: acme }                 # P2: projects: [...]
  failMode: closed                     # unknown versions when the control plane is unreachable
  rules:
    - name: deny-malware
      when: 'advisories.exists(a, a.id.startsWith("MAL-") && !a.withdrawn)'
      effect: deny
      stage: [admission, continuous]
      mode: enforce
    - name: deny-critical-without-review
      when: 'advisories.exists(a, a.severity == "CRITICAL")'
      effect: require
      require: { approval: { group: security } }
      mode: monitor                    # observe first
    - name: cooldown
      when: '!pkg.firstParty'
      effect: require
      require: { age: 72h }            # rendered into engine cooldown (ADR-0017)
    - name: license-allowlist
      when: 'pkg.license != "" && !(pkg.license in ["MIT","Apache-2.0","BSD-3-Clause","ISC"])'
      effect: require
      require: { approval: { group: legal } }
    - name: first-party-provenance
      when: 'pkg.firstParty'
      effect: require
      require: { provenance: forgejo }
```

### 7.2 Rule language

Rules use **CEL** (`github.com/google/cel-go`):

- Go-native, sandboxed and non-Turing-complete, with fast compiled evaluation that is safe in the data plane.
- Type-checked against a declared fact schema: `pkg.*`, `version.*`, `advisories[]`, `principal.*`, `now`.
- Easy for agents and humans to read.

**Rejected alternatives:**

- **OPA/Rego:** more expressive, used by Cloudsmith and Harness. But it is heavier, harder to type-check, and less natural for this mostly boolean predicate use case. It can be added later as an evaluator kind.
- **Go plugins:** rejected outright.

### 7.3 Decision semantics

- **Key:** `(purl@version, artifact_digest?, scope)`. Without a digest, a decision covers all artifacts of the version. With a digest, it pins one. A digest mismatch with a pinned decision is `denied: digest drift`.
- **States:** `unknown → pending → allowed | denied`. Any state can move to any other on re-evaluation. Every transition is an immutable `decision_events` row with its cause.
- **Combining rules:**
  - Ordering: `deny` > unsatisfied `require` > `allow`.
  - Waivers turn specific unsatisfied requirements or denies into satisfied, with expiry.
  - Monitor-mode rules contribute to a shadow decision (recorded and reported, not enforced), which is how "what would enforce do?" is answered (FR-4.6, FR-4.9).
- **Rendering to the engine:**
  - `denied` and `pending` become denylist entries. Ranges are collapsed into VERS entries when a rule covers a range.
  - `require.age` becomes engine cooldown (per ecosystem and package), and waivers become cooldown `exempt`.
  - Everything else is enforced by admission and the gateway.
- **Dry run:** `POST /v1/policies:dryRun` recomputes shadow decisions for all known versions under the candidate policy and returns a diff: newly denied or pending versions, plus the projects that used them in the last N days.

### 7.4 Policy v1 in M4 (the plan, corrected as it is built)

M4 builds the synchronous part of the model above. This section is the plan; it is corrected where the build differs. What M4 leaves for later is listed at the end.

**Documents.** `PUT /v1/policies/{name}` takes the YAML source (`{"source": "…"}`), compiles it and keeps the source as written, with a revision per change; `DELETE` removes one. Every applied document is in force: their rules are combined, and the fail mode is `closed` if any document says so. A document that does not compile is refused with each error and its rule. M4 accepts:

| Field | M4 |
|---|---|
| `apiVersion`, `kind`, `metadata.name` | `airlock/v1`, `Policy`, the name in the URL |
| `spec.scope` | `{org: …}` only; `projects` is refused until M11 (ADR-0012) |
| `spec.failMode` | `closed` (default) or `open` |
| `rules[].effect` | `deny`, or `require` with `age` only; other requirements are refused until M6 |
| `rules[].mode` | `enforce` or `monitor`; **omitted means `monitor`** (ARCH-POL-3) |
| `rules[].stage` | `admission`, `continuous`; omitted means both |

**Facts** (the CEL environment, `internal/shared/rules`, the same in both planes):

| Fact | Type | Notes |
|---|---|---|
| `pkg.purl`, `pkg.ecosystem`, `pkg.name` | string | Versionless package URL, its type (`npm`, `pypi`, `golang`, `cargo`, `gem`), and name |
| `pkg.firstParty` | bool | Always false until M8 |
| `version.version`, `version.purl` | string | |
| `version.published` | timestamp | When the registry published it, from release data (M6, §7.5). Unknown is CEL's zero, 1970-01-01T00:00:00Z, and always so at admission; test `version.published > timestamp("1970-01-01T00:00:00Z")` to require a known time |
| `advisories` | list | Each `{id, aliases, severity, cvss, withdrawn, vex}`; `severity` is `critical`, `high`, `medium`, `low` or `unknown`, as in M3 reports. `vex` (from M7) is the status of the VEX statement in force for the vulnerability in the version (`not_affected`, `affected`, `fixed`, `under_investigation`), or empty; always empty at admission (§7.6). The open findings' advisories for the version, all members of a group |
| `now` | timestamp | |

There is no `principal` until project-scoped rules (M11): admission has no client identity (§6.2).

**Decisions.** The policy module computes a decision for every catalog version: on a policy change (all versions), when matching considers a version (its advisories may have changed), on a new catalog version (those versions), and for all versions each time the control plane starts. These are jobs (`policy.decide`, `policy.decide_all`; `internal/cp/policy/decide`), enqueued in the transaction of the change. A decision is `allowed` or `denied`, plus a shadow state from monitor rules (§7.3), and lists the rules that matched with their evidence (advisory IDs). Every change of state or shadow state is a `decision_events` row with its cause (ARCH-POL-2). Decision IDs are `d_` and a ULID. `pending` arrives with requirements in M6.

**Cooldown.** `require: {age: …}` rules are rendered as engine cooldown, not as decisions: a rule's `when` may use only `pkg.ecosystem` (checked by partial evaluation at compile time), so it renders as a per-ecosystem cooldown; several rules for one ecosystem take the longest age. A monitor age rule is not rendered and appears in `airlockctl why` only. Durations travel as Go durations (`72h0m0s`).

**Snapshot v2** (`airlock.snapshot/v2`): v1's content plus

```json
{ "policy": { "fail_mode": "closed",
              "rules": [{"id": "org-default/deny-malware", "when": "…", "effect": "deny",
                         "mode": "enforce", "stages": ["admission", "continuous"]}] },
  "decisions": { "denied": [{"purl": "pkg:npm/x@1.2.3", "id": "d_…", "reason": "…"}] },
  "cooldown": { "ecosystems": {"npm": "72h0m0s"} },
  "advisories": { "digest": "<sha256 of the index's JSON>", "size": 41000000 } }
```

- The edge asks for v2 with `GET /v1/dataplane/snapshot?schema=airlock.snapshot/v2`. A control plane from before M4 ignores the parameter and serves v1; an edge from before M4 does not send it and gets v1. Both forms share one revision sequence, so a revision means the same state either way (N-1 skew, ARCH-API-4); their ETags differ (v2 `"42-v2"`; v1 keeps the bare `"42"` it had before M4, which pre-M4 edges send back as `If-None-Match`). Each revision is stored in both forms, with the last decision event its compile saw (`decision_seq`), which tells `why` which revision first carried a decision. An edge holding v1 enforces no policy, and says so in its log and metrics. `policy` is absent when no policy is in force.
- The **advisory index** (`airlock.advisories/v1`) holds every advisory that is not withdrawn for the five ecosystems, with what it says of each package (listed versions, SEMVER and ECOSYSTEM ranges), so admission can match a version never seen before, including a new malicious package (`MAL-`). That is about 280,000 entries, nearly all `MAL-` (measured 2026-12-24). It is a **snapshot part**: built by a job (`policy.advisory_index`) when advisories change, stored gzip-compressed (`policy.snapshot_parts`, the newest 3 kept), and served by digest at `GET /v1/dataplane/snapshot/parts/{digest}`. The snapshot carries only its digest and size, so the snapshot stays small and edges fetch the index only when advisories change. Delta snapshots remain the next step if churn becomes a problem (§8.2).
- There is no list of allowed versions: it would change with every new version and make edges download the snapshot again each time. So while the control plane is unreachable, a fail-closed edge refuses versions it has not cached, even ones another edge fetched.

**Enforcement at the edge** (ADR-0015, `internal/edge/engineconf`): the edge renders the denylist from `decisions.denied` (reason: the rule, the advisory, the decision ID and `airlockctl why`), cooldown from `cooldown`, and its own scanner registration (block mode, the engine's `fail_open` off, a bearer token the edge makes once and keeps in the directory it shares with the engine); has the engine check the file, writes it, reloads and checks the engine's denylist entry count. A refused file is kept as `engine.yaml.rejected` and the previous one put back. `airlock-edge render-engine-config` writes the first file before the engine starts, since the engine reads `scanning` only then. A rule the edge cannot compile (from a newer control plane) fails every evaluation, so an enforce rule refuses rather than admits. Then:

- **Cached and new downloads of a denied version** are refused by the engine with 403 and the reason. npm, PyPI and Cargo metadata hide it, so resolvers pick the previous version; Go and RubyGems still list it and the download is refused (U6, `docs/ecosystems.md`).
- **Admission** (`POST /_airlock/admission`, on its own internal listener, `internal/edge/admission`) answers the engine's scanner contract for every cache miss: a denied decision denies; otherwise the admission-stage rules run against the snapshot's facts (the advisory index's advisories for the version). An enforce deny denies. Otherwise, if the last successful snapshot poll is older than `snapshot.stale_after` (default 60 s) and the fail mode is `closed`, it denies, saying the control plane has not answered and to try again later; `open` allows and logs a warning on every use (ARCH-FAIL-2). Otherwise it allows. The engine caches nothing it was refused, so the next request is decided again. With policies of different fail modes, the snapshot's fail mode is `open` only if every policy's is. Every verdict on a version without a decision is sent as an `admission.notice` event, so the control plane records the decision.
- **Evidence** in a match is the advisories that make the rule match on their own (so a `MAL-` rule names the `MAL-` advisory, not every advisory of the version), or all of the version's advisories if none does alone.
- **Without any policy applied** there are no rules, no denied versions and no cooldown, and admission allows: Airlock behaves exactly as before M4. The starter rules (`deploy/examples/policy/starter.yaml`: deny `MAL-`, enforce; deny critical, monitor; 72 h cooldown, enforce) are an example to apply, not a default.

**CLI and API.** `airlockctl policy apply|get|list|delete|diff|dry-run`, `decision show <id>` and `why <purl@version>`. `why` reconstructs a refusal (ARCH-POL-4): the decision and its history, the rules that matched in each mode, their evidence, the snapshot revision that first carried the decision, and any cooldown that applies. `POST /v1/policies:dryRun` takes a candidate document and returns, for every catalog version whose state or shadow state would change, the before and after, and the projects that used it in the last 30 days.

**Left for later:** `pending`, approvals, waivers and the other requirements (M6); per-project rules (M11); `published_at` facts (the catalog does not record publish times yet); pinned digests; `decision.revoked` webhooks listing the projects that used a revoked version.

---

### 7.5 Policy v2 in M6 (the plan, corrected as it is built)

M6 adds `pending`: a version waits for a person (ADR-0017). The engine's cooldown stays the only notion of age; `scan` is M7.

*As built so far:* pending decisions and approval rules (documents, decisions, snapshot, admission); approvals (requests, approve and deny, asking, webhooks, the snapshot's exemptions and the engine's `cooldown.exempt`); waivers (add, list, revoke, expiry, webhooks, cooldown); release data and pre-evaluation.

**Documents.** `effect: require` takes `require: {approval: {group: <name>}}` (or `{approval: {}}`) as well as `age`, each in its own rule. `group` is recorded and shown, but until M9 any admin-token holder can approve. `scan` and `provenance` are refused, naming M7 and M8.

**Decisions.** States are `allowed`, `pending` and `denied`. Enforce rules combine as deny > unsatisfied approval > allow, and monitor rules give the shadow state the same way. An approval requirement is satisfied by an approval of the version. A waiver satisfies the rules it names, deny rules included, for the versions it covers, until it expires. A decision that becomes `pending` opens an **approval request** for the version, one per version whatever the number of rules, and fires `approval.requested`. Every change is a `decision_events` row with its cause: `approved by <name>`, `waiver w_… added` or `waiver w_… expired`.

**Approvals.** `airlockctl pending` lists open requests. `airlockctl approve|deny <purl@version> --as <name> [--reason …]` decides one: approve satisfies the version's approval requirements and lifts its cooldown; deny makes the decision `denied`, with the approver and reason as evidence. `airlockctl request <purl@version> --as <name> --reason …` asks for a version before any build needs it, for example to lift its cooldown for an urgent fix; the version is put in the catalog and decided. Until M9 the approver is whoever holds an admin token, and the audit log records the name they give (`--as`). Webhooks: `approval.requested`, `approval.decided`. A request records the approval rules and groups that wanted it when it opened (`policy.approval_requests`, migration 0019); one per version, so a version re-decided as pending opens none. Approving or denying audits the change, has the version decided again (cause `approval`), and is the latest answer: it can be given again.

**Waivers.** `airlockctl waiver add <purl[@version]> --rule <id>… --expires <duration or date> --reason … --as <name>`, `waiver list` and `waiver revoke <id>`. A waiver names a version, or a package (every version), and the rules it waives; it must have a reason and expires at most 365 days ahead. Waiving an age rule lifts cooldown: a version waiver adds the version to `cooldown.exempt`, and a package waiver sets the package's cooldown to `0`. A job (`policy.waivers`) runs every minute, and once more at each waiver's warning time and expiry (queued when the waiver is added): 7 days before expiry, or at once if that has passed, it fires `waiver.expiring` once; at expiry it decides the waiver's versions again, which restores the state the policy gives them, and fires `waiver.expired`. Adding and revoking decide the covered versions again too; decision events name the cause (`waiver w_… added`, `revoked`, `expired`). The rules a waiver names must be in force when it is added. Webhooks: `waiver.added`, `waiver.revoked`, `waiver.expiring`, `waiver.expired`. Waivers are rows in `policy.waivers` (migration 0020), kept after they end. IDs are `w_` and a ULID; requests are `apr_`.

**Snapshot v2, additive.** `decisions.denied` entries gain `state` (`denied`, or `pending`, with a reason that says approval has been requested and how an approver gives it). An edge from before M6 reads the entry as denied and refuses the version: it fails closed. Approval rules travel in `policy.rules` with `effect: deny` and an `approval` field: an edge from before M6, which knows only deny rules, refuses what they match; an edge from M6 makes it pending. The snapshot also gains `exemptions`, the approved and waived versions, so that admission does not refuse them again; an edge from before M6 ignores them and goes on refusing. The edge renders the approved versions among the exemptions as the engine's `cooldown.exempt` (with "approved by <name>: <reason>"), and package waivers of age rules as `cooldown.packages: 0`; an edge from before M6 ignores the exemptions and lifts no cooldown. Admission evaluates enforce approval rules for a version it has no decision for: if one matches, it refuses with "pending approval", and its notice puts the version in the catalog, whose decision opens the request. The verdict is counted as `why="pending"` in `airlock_edge_admissions_total`.

**Release data and pre-evaluation.** The catalog reads publish times and version lists through `catalog.Upstream` (`internal/cp/catalog/upstream`, with `git-pkgs/enrichment`): each registry's API by default, at base URLs that can be configured; ecosyste.ms if `upstream.source: ecosystems`. A job (`catalog.releases`) runs hourly (`upstream.poll_every`) over the packages used in the last 30 days (`upstream.window`). It records each version's publish time, and puts new versions in the catalog (source `upstream`), which decides them. So an approval request for a new release is open before a build asks for it, often while cooldown still hides the release. `version.published` is a fact (the zero timestamp when it is unknown, which CEL shows as 1970-01-01T00:00:00Z; always unknown at admission), and `airlockctl why` says when a version leaves cooldown: its publish time plus the longest enforce age rule for its ecosystem, as the engine applies it, unless an approval or a waiver of an age rule lifts it. *As built:* `catalog.versions` gains `published_at` and `source` (`usage` or `upstream`), and `catalog.packages` `last_seen_at` (kept to within an hour) and `releases_polled_at` (migration 0021). Only releases published within `upstream.window` are added, so a package's first read does not put its history up for decision; publish times are recorded for every version the catalog has, and versions whose publish time is recorded or changes are decided again (cause `release data`). A run reads at most 1000 packages; a registry that fails is tried again next run. The registries source uses `git-pkgs/registries` directly (base URLs per ecosystem), the ecosyste.ms source `git-pkgs/enrichment`.


### 7.6 Integrations in M7 (the plan, corrected as it is built)

M7 lets other tools read Airlock's data and add to it (ADR-0018). Nothing in it relaxes enforcement on its own.

*As built so far:* webhooks (endpoints, filters, signing, `decision.changed`); external findings (OSV, CycloneDX and SARIF).

**Webhooks, generalized.** `webhooks.endpoints` lists endpoints, each with a URL, the event types it wants (`*`, `finding.*`, exact names) and a secret; `webhooks.url` stays as one endpoint that wants every event. Every event Airlock fires goes through it: `finding.*`, `approval.*`, `waiver.*`, and new `decision.changed` (a version's effective state changed, with the cause) and `scan.verdict`. Deliveries are signed per Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`); an endpoint without a secret is sent unsigned. Up to 10 attempts with backoff, as in v1; `webhook-id` is the same on every attempt so receivers can drop repeats. *As built:* `decision.changed` is sent when a decision's state changes, and for a first decision that is not `allowed` (a first `allowed` decision is the usual case); shadow-only changes send nothing. Each delivery is a `webhook.deliver` job per (event, endpoint); one for an endpoint no longer configured fails and is retried, and deliveries queued before M7 go to `default`. `scan.verdict` comes with fan-out.

**External findings.** `POST /v1/findings:ingest?source=<name>` takes a report: OSV JSON (records, with the affected package URLs and versions), CycloneDX VDR/VEX (vulnerabilities whose `affects` name components by purl), or SARIF (results whose `properties.purl` or logical location is a purl, and whose rule ID is the advisory). A report states the findings of the versions it names: findings of that source for those versions that it no longer lists resolve. Versions not in the catalog are added. Advisories known only from a report are stored with their source and a minimal record. Findings keep their source (`osv` is native), never overwrite another source's, and are grouped with the others by alias as in M3, so a CVE reported by Dependency-Track and its GHSA from OSV are one finding with two sources. `airlockctl vulns --source <name>` and `GET /v1/findings?source=` filter by source. *As built:* `internal/cp/vuln/external` parses reports (osv-scanner's JSON and OSV records listing versions; CycloneDX VDR/VEX, whose `not_affected`/`resolved` analyses are statements rather than findings; SARIF whose results name a purl), and `match.Matcher.Ingest` stores one in a matching transaction, with the audit entry (`findings.ingest`). Reconciliation, grouping and webhooks are matching's, with a source: OSV matching reconciles only `osv` findings, a report only its own source's, and grouping, reports and the policy facts take every source (an advisory reported by two sources is one fact). Reported advisories are `vuln.advisories` rows with their `source` (migration 0022) and no packages; OSV's ingest replaces such a row, a report never replaces OSV's. External findings reach policy at the control plane, not at admission: the snapshot's advisory index is OSV's. Ingest needs `vuln.enabled`. `airlockctl findings ingest <file> --source <name>`.

**VEX.** `POST /v1/vex` (and `airlockctl vex add|list|revoke`) records a statement: advisory (any alias), package, versions (all, or a vers range), status (`not_affected`, `affected`, `fixed`, `under_investigation`), justification and author (`--as`). CycloneDX VEX reports add statements too, with their source as author. Reports apply statements: a finding with a `not_affected` statement is shown with it, and hidden by default (`--all` shows it). Policy sees each advisory's `vex` status, and a rule ignores not-affected advisories only if its expression says so (`a.vex != "not_affected"`). A statement, added or revoked, has the versions it covers decided again (cause `vex …`). *As built:* statements are `vuln.vex_statements` rows (migration 0023), revoked rather than deleted; `versions` is empty (every version), one version, or a vers range. A statement names the vulnerability by one ID and applies to a finding if that ID is any of the finding group's IDs, whatever source reported it; the newest statement in force that covers the version wins (`vuln.EffectiveVEX`). A `not_affected` statement needs a justification or detail. The `--all` of the plan is `airlockctl vulns --not-affected` (`?not_affected=show`), since `--state all` already means open and resolved; the STATE column shows a statement's status. A CycloneDX report's analysis is a statement of the report's source (`not_affected` or `false_positive` → `not_affected`, `resolved` → `fixed`, `exploitable` → `affected`, `in_triage` → `under_investigation`); the source's next statement of the same vulnerability and version replaces it, a repeat of the same one changes nothing, and a report that names the version without it revokes it (a report's statements, like its findings, are the whole truth for the versions it names). Facts carry `a.vex` at the control plane only: at admission it is empty, so a rule written `a.vex != "not_affected"` decides a cache miss as if no statement existed, the stricter reading, until the control plane decides the version. An edge from before M7 compiles a rule that names `vex` as broken and refuses what it applies to (fails closed) until upgraded. Redecisions record cause `vex statement`.

**Dependency-Track.** `internal/cp/connectors/dtrack`, set by `dtrack.url` and `dtrack.api_key` (REST API v1 of Dependency-Track v5). Each Airlock project is a Dependency-Track project of the same name, and each branch a project version (`main` when a build names none). When a build ends, its SBOM is uploaded to its project version (`PUT /api/v1/bom`, created if missing), so the version holds the latest build of each branch. A job (`dtrack.pull`, hourly, `dtrack.pull_every`; at once on `POST /v1/connectors/dtrack/sync`) reads each project version's findings and analysis decisions and ingests them as source `dtrack`; analysis states become VEX statements (`NOT_AFFECTED` → `not_affected`, and so on). PR CI and the demo use a fake in `test/fixtureregistry`; a nightly workflow runs the same scenarios against the real image. *As built:* the build end is a `build.metadata` event with `finished_at` (`airlockctl ci end`): the data-plane ingest queues `dtrack.upload` (keyed by build, `dtrack.upload_delay` later, so the build's last fetches have reached the ledger), which uploads the build's CycloneDX SBOM to project version branch (or `main`). `dtrack.pull` lists Dependency-Track's active project versions, keeps those whose name is an Airlock project's path, reads each one's components and findings (`GET /api/v1/component/project/{uuid}`, `GET /api/v1/finding/project/{uuid}?suppressed=true`), and ingests them as one CycloneDX VDR of source `dtrack` (actor `connector:dtrack`): every component with a package URL is a version it names, so a finding Dependency-Track drops resolves here, and its analysis becomes the statement of source `dtrack`. Dependency-Track analyzes per project, Airlock's statements are org-wide: a finding's analysis counts only where every project version with it agrees, or `exploitable` where any says so. `airlockctl dtrack sync`. The fake is `fixtureregistry.DTrack` (`/dtrack/`, with `/_fixture/` routes to add vulnerabilities and analyses and to list uploads). The nightly job (`dtrack-nightly` in `.github/workflows/nightly.yml`) runs `TestRealDependencyTrack` (build tag `dtrack`) against `dependencytrack/apiserver:4.14.8`, bootstrapped by `test/dtrack/bootstrap.sh`: Dependency-Track's published image is 4.14, not the v5 ADR-0018 names; the client uses only REST API v1 endpoints, which v5 keeps. A version no Dependency-Track project lists any longer keeps its `dtrack` findings until a report names it again.

**Scanners: fan-out mode.** By default the engine calls admission and any third-party scanners itself, and their verdicts are not seen by Airlock. With `scanning.fanout` on the edge, admission is the engine's only block scanner, and it calls the scanners in `scanning.scanners` itself (the engine's scanner contract, passing the engine's `fetch_url` through), concurrently, after its own decision allows. Any scanner refusing, failing or timing out refuses the artifact (fail closed, ARCH-FAIL-2), with the scanner's reason and Airlock's next step. Each verdict is shipped to the control plane as evidence (scanner, verdict, reason, findings, the artifact's digest when the engine gives one) through the spool, like usage, and fires `scan.verdict`. `airlockctl why` shows a version's verdicts. A refused artifact is not cached, so its next fetch is scanned again. *As built:* there is no `scanning.fanout` switch. The edge already owns the engine's whole `scanning` block (ADR-0015, `engine.base_config` may not set it), so third-party scanners can only be admission's: they are `admission.scanners` in the edge's configuration, and admission calls them whenever its own decision admits a cache miss (including with no policy in force). Their timeouts sit inside `admission.timeout`. The edge renders the engine's `scanning.fetch_base_url` as `engine.url` (or `admission.fetch_base_url`), since the edge does not serve the engine's `/_internal` routes. Verdicts are `scan.verdict` usage events (scanner, outcome `pass`/`fail`/`error`, reason, findings; no digest, which the engine's contract does not give), recorded once per event in `policy.scan_verdicts` (migration 0024) keyed by the versioned package URL, shown in `GET /v1/packages/{purl}/why` (`scans`) and sent as `scan.verdict` webhooks. A pre-M7 control plane rejects the events per event and the edge drops them; enforcement does not depend on them. The fixtures stack's scanner is `fixtureregistry.Scanner` (`/scan`): it fetches each artifact from `fetch_url` and refuses names with `-mal-` and the EICAR signature.

**The `scan` requirement.** `require: {scan: {scanner: <name>, valid_for: <duration>}}`. It is satisfied by a passing verdict from that scanner younger than `valid_for` (default: forever). A failing verdict makes the version `denied`, with the verdict as evidence; no verdict yet leaves it as the other rules decide, and admission, which runs every scanner on a first fetch, supplies one. When a verdict expires or the policy asks for a scanner the version has no verdict from, the control plane asks the edges for a rescan through the snapshot (`scans.requested`); an edge holding the artifact serves it to the scanner at a link it signs itself (`/_airlock/scan-fetch`, HMAC, minutes to live, on the edge's internal listener), streaming it from the engine, and ships the verdict. A failing rescan denies the version, which the denylist then enforces (revocation, §6.5). *As built:* a scan rule is `effect: require` with `require.scan` alone (`valid_for` from 1m to 365d; none is for ever), and snapshots carry it as a require rule without an age, which edges before M7 ignore: its denials reach them as decisions. The control plane decides it (`rules.DecideWith`, from each scanner's latest verdict, `policy.scan_verdicts`): the scanner's latest verdict `fail` denies with evidence `scan:<scanner>` (a waiver of the rule lifts it; an approval does not); `pass`, `error` or none leaves the version to the other rules. An error does not deny, since admission already refused that fetch (fail closed) and an error says nothing about the bytes; it asks for a rescan instead. Each new verdict has its version decided again (cause `scan verdict`), and a pass that will outlive `valid_for` schedules a decision for then (`scan verdict aged`). Deciding a version keeps its rescans in `policy.scan_requests` (migration 0026): for each scanner a matching scan rule names, when the version has no verdict from it, an error, or a pass older than `valid_for`; a fail asks for none. `airlockctl why` lists them (`rescans`). An edge can fetch only what it served, so a request names the artifact and the path package clients fetched it at: from M7 `usage.artifact` events carry `path` for an artifact served whole (status 200), and the catalog keeps each artifact's latest (`catalog.artifacts.path`, migration 0025). The snapshot's `scans.requested` lists requests with a path, oldest first, at most 1000. An edge with that scanner (`admission.Rescanner`) fetches the artifact from the engine by that path, which serves it from its cache (or fetches it again, through admission, if evicted), stages it in a temporary file, and gives the scanner a capability link of its own (`/_airlock/scan-fetch?t=<random token>` on the admission listener, at the host of `admission.url`; live only while the scan lasts, at most five minutes) instead of an HMAC: the token is random and never leaves the edge but in the scan request. It ships the verdict as a `scan.verdict` event. Each edge does each request once per process, one at a time, and tries again every ten minutes after an error or an engine it could not reach; every edge with the scanner may scan it, and the first verdict ends the request. The fixtures stack's scanner refuses, from then on, a package named to `POST /scan/flag?name=`, as a scanner whose signatures were updated would (e2e `TestRescanDenies`).

**ClamAV.** `cmd/airlock-clamav`: an adapter that speaks the scanner contract, fetches the artifact from `fetch_url` and streams it to `clamd` over its socket (`INSTREAM`); `FOUND` refuses with the signature name. The dev stack can run `clamd` and the adapter (compose profile `clamav`); CI's fixtures stack uses the fixture scanner, and the adapter's tests use the EICAR test signature. *As built:* the adapter is `internal/clamav` (wired by `cmd/airlock-clamav`, configured by `AIRLOCK_CLAMAV_*`). It streams the fetched artifact to clamd in 64 KiB `INSTREAM` chunks without staging it, up to `AIRLOCK_CLAMAV_MAX_BYTES`; a signature is `{allowed: false, reason: "<signature> FOUND"}` with one critical finding, and every failure (fetch, clamd, size, an answer that is not `OK` or `FOUND`) is HTTP 502, which Airlock records as `error` and refuses. The dev stack's overlay is `make up CLAMAV=1` (`compose.clamav.yaml`, clamd `clamav/clamav-debian:1.4`, the multi-arch image, with ClamAV's own signature updates), rather than a compose profile, since the edge's configuration has to name the scanner. Unit tests use a fake clamd that speaks the protocol and finds EICAR; the nightly job `clamav-nightly` runs `TestRealClamd` (build tag `clamav`) against real clamd with only `test/clamav/airlock-test.ndb`, an offline signature for EICAR, which clamd also finds inside an npm tarball.

---

## 8. Interfaces

### 8.1 Control plane public API (`/v1`, OpenAPI 3.1, JSON)

| Group | Endpoints (illustrative) |
|---|---|
| Identity | `POST /v1/projects`, `POST /v1/projects/{p}/tokens`, `POST /v1/builds`, `POST /v1/token/exchange`, `DELETE /v1/tokens/{id}` |
| Ledger | `GET /v1/usage?purl=&project=&build=&since=`, `GET /v1/packages/{purl}/users` |
| Catalog | `GET /v1/packages/{purl}`, `GET /v1/packages/{purl}/versions` |
| Policy | `PUT /v1/policies/{name}`, `POST /v1/policies:dryRun`, `GET /v1/decisions?state=pending`, `GET /v1/decisions/{id}`, `POST /v1/waivers`, `POST /v1/approvals/{id}:approve` |
| Vuln | `GET /v1/findings?project=&build=&severity=`, `POST /v1/vex`, `POST /v1/findings:ingest` |
| SBOM | `GET /v1/builds/{id}/sbom?format=cyclonedx`, `GET /v1/projects/{p}/sbom`; declared files go to the edge, `PUT /airlock/v1/build/declared` (ADR-0016) |
| Reports/exports | `GET /v1/reports/{name}`, `POST /v1/exports` → job → download URL |
| Connectors | `POST /v1/connectors/forgejo/webhook`, `POST /v1/connectors/dtrack/sync` |
| System | `GET /v1/status` (planes, edges and snapshot revisions, queue depths), `/metrics`, `/healthz`, `/readyz` |

### 8.2 Data plane ↔ control plane (`/v1/dataplane`, authenticated as an `edge` principal)

**Snapshot (control plane → data plane):** `GET /v1/dataplane/snapshot`. The response is a signed envelope:

```json
{ "schema": "airlock.snapshot/v1", "revision": 1842, "issued_at": "…",
  "policy": { "rules": [/* compiled CEL source + ids */], "fail_mode": "closed" },
  "decisions": { "denied": [{"purl":"pkg:npm/x@1.2.3","id":"d_…","reason":"…"}],
                 "pending": [ … ], "allowed_digests": [ … ] },
  "cooldown": { … }, "routes": { … }, "first_party": { … },
  "advisory_index": { "pkg:npm/x": [ {"id":"MAL-…","ranges":"vers:npm/…"} ] },
  "identity": { "mode": "asserted", "registered_projects": [ … ],
                /* stage 2: */ "token_hashes": [ … ], "revoked": [ … ], "build_token_jwks": { … } },
  "signature": "ed25519:…" }
```

Delta snapshots (`?since=revision`) come later, once sizes warrant them.

*As built in M2:* the envelope is `{"snapshot": {…}, "key_id", "signature"}` rather than a `signature` field beside the content, so the signature covers the snapshot's exact bytes and verifiers need no canonical JSON. `key_id` is the first 8 bytes of the public key's SHA-256, in hex. The control plane (`internal/cp/policy`) compiles the snapshot on each poll and issues a new revision, under an advisory lock, only when the content's digest changes or the signing key does; `policy.snapshots` keeps each envelope as served. M2 content: `identity.mode`, `identity.require_registered_project` and `identity.registered_projects`.

**Events (data plane → control plane):** `POST /v1/dataplane/events` takes `{schema: "airlock.events/v1", batch_id, events: [...]}`, authenticated with the edge's token (which names the edge, so the body does not). Delivery is idempotent on event ID: the response counts `accepted` and `duplicates`, and lists `rejected` events with a reason, which the edge drops because resending cannot succeed. Unknown fields are ignored, so newer edges can add optional ones; an unknown event type is rejected per event, not per batch. Event types (M2 implements `usage.artifact`, with kind `artifact`, `metadata` or `other`; M4 `admission.notice`):

- `usage.artifact`
- `usage.metadata.rollup`
- `admission.notice`: the `usage.artifact` fields, without identity, for a version admission ruled on without a decision (status 200 admitted, 403 refused). The control plane records the version in the catalog, which decides it (and matches its advisories); it is not usage, so the ledger does not count it. A pre-M4 control plane rejects it per event.
- `edge.heartbeat` (snapshot revision, engine version, spool depth)

All schemas live in `api/` as JSON Schema and generated Go types. Compatibility rule: add optional fields only within a major schema version, and support both N and N-1 in each direction (NFR-7).

### 8.3 Edge ↔ engine

- HTTP over loopback.
- The scanner contract (engine → edge).
- Config file plus `proxy reload` (edge → engine).
- The JSONL access log (engine → edge).
- Engine version compatibility is pinned and covered by a contract test suite in CI (§12).

---

## 9. Data model (control plane, PostgreSQL)

Schemas per module. Main tables:

```
identity.orgs(id, name)
identity.projects(id, org_id, path UNIQUE, owners, created_at)
identity.principals(id, kind, project_id NULL, name, created_at, disabled_at)
identity.tokens(id, principal_id, hash UNIQUE, scopes, expires_at, revoked_at, last_used_at)
identity.builds(id, project_id, external_id, commit, branch, pipeline_url, started_at, finished_at)

catalog.packages(purl PK, ecosystem, name, first_party bool, license, repository_url, ...)
catalog.versions(id bigint PK, package_purl, version, first_seen_at, published_at, yanked, source)
                                                  -- (package_purl, version) UNIQUE; the ledger's compact
                                                  -- tiers refer to versions by id
catalog.artifacts(version_id, filename, digest_sha256, size, first_seen_at)
catalog.provenance(version_purl, source, repo, commit, publisher, published_at, raw jsonb)

ledger.usage_events(id ULID, ts, edge_id, principal_id, project_id, build_id, purl, version,
                    filename, digest, ecosystem, kind, cache, status, decision_id, decision_rev,
                    client, bytes)                      -- PARTITION BY RANGE (ts), monthly
ledger.usage_daily(day, project_id, version_id, count, bytes)   -- M2: artifacts only
ledger.build_manifests(build_id PK, project_id, version_ids bigint[], first_at, last_at)
                                                  -- compact per-build component set (§9.1)
ledger.usage_summary(project_id, version_id, first_seen, last_seen, build_count, last_build_id)
ledger.archive_segments(period, tier, uri, rows, sha256, archived_at)
ledger.declared_files(build_id, sha256, project_id, file, ecosystem, bytes, parts, parts_seen, declared_at)
ledger.declared_components(build_id, sha256, version_id, scope)   -- M5: the file is not kept (ADR-0016)

policy.policies(name, revision, doc jsonb, applied_by, applied_at)
policy.decisions(id, purl_version, digest NULL, scope, state, shadow_state, reasons jsonb,
                 not_before, expires_at, next_check_at, revision, updated_at)
policy.decision_events(id, decision_id, from_state, to_state, cause, actor, at, evidence jsonb)
policy.evidence(id, decision_id, kind, source, result, payload jsonb, valid_until, at)
policy.waivers(id, selector, scope, waives jsonb, justification, approver, expires_at, revoked_at)
policy.approval_requests(id, decision_id, group, requesters[], state, decided_by, decided_at)
policy.snapshots(revision PK, issued_at, digest, size)

vuln.advisories(id PK, aliases[], ecosystem, summary, severity, cvss, ranges jsonb,
                withdrawn_at, modified_at, raw jsonb)
vuln.findings(id, advisory_id, version_purl, source, state, first_seen_at, resolved_at)
vuln.vex_statements(id, advisory, package_purl, versions, status, justification, detail,
                     author, source, created_at, revoked_at, revoked_by)

reports.exports(id, dataset, format, project_id, project, since, until, state, error,
                files jsonb, by_actor, created_at, finished_at)

jobs.queue(id, kind, key UNIQUE NULL, payload, run_at, attempts, locked_until, last_error)
audit.log(id, at, actor, action, target, before jsonb, after jsonb)
```

**As built in M2:**
- Catalog versions have `bigint` IDs (`catalog.versions.id`), which the ledger's compact tiers refer to.
- `build_manifests.version_ids` is a sorted `bigint[]` for now, not the delta-encoded `bytea`; declared IDs come with M5.
- Retention settings (`ledger.hot`, `archive`, `daily`, `builds`, `summary`) exist and are reported by `GET /v1/status`, but every one defaults to forever and nothing is pruned: the defaults in the table above take effect with the archive (M9).
- Anomalies (`ledger.anomalies`, `GET /v1/anomalies`, `airlockctl anomaly list`): one kind so far, `new_network`. A network is a source IP's /24, or /64 for IPv6. Each project's first network is its baseline; every later new one is flagged once, from any event with a project and a source IP. In M2 edges ship only package downloads, so those are what can raise one; metadata requests will count once edges ship them (`usage.metadata.rollup`). Per-project advisory locks make concurrent batches agree on the baseline. Flags only: nothing is blocked, and "a build seen from many IPs" (§5) is not built yet. CI on shared cloud runners will raise many flags; tuning (allowed networks, a learning period) comes with policy.
- The compact tiers count only events that are usage: an `artifact` with a package and version, a 2xx status, and a named project. Every event is still kept raw in `usage_events`, including anonymous and failed requests.
- The ledger refers to identity and catalog rows by ID, with no foreign keys across modules (ARCH-MOD-3).
- Monthly `usage_events` partitions are created by the ingest as events for a new month arrive.
- Ingest rejects events older than 90 days (the default hot window) or more than an hour in the future.

**As built in M9a (exports):**
- `POST /v1/exports` records a `reports.exports` row and queues a `reports.export` job in one transaction (audited as `export.create`). The job streams the dataset a page at a time (keyset order, 5000 rows) to storage (`storage.url`, ADR-0019) at `exports/<id>/<dataset>.<format>`, counting rows and hashing on the way, then records the file. `GET /v1/exports/{id}` signs fresh download links (`storage.link_ttl`).
- Datasets: `usage` (one row per project and version, the rows of `/v1/projects/{p}/usage`), `events` (the hot ledger, without source IPs or user agents), `decisions` and `findings` (as stored, VEX not applied; with a project, the versions it used). SBOM bundles are not built: a project's or build's SBOM is already one request (`/v1/…/sbom`).
- Reports read other modules only through published views (ARCH-MOD-4): `identity.pv_projects`, `identity.pv_builds`, `ledger.pv_usage_events`, `ledger.pv_usage_summary`, `catalog.pv_versions`, `policy.pv_decisions` and `vuln.pv_findings` (migrations 0027-0029, 0033-0034), each documented as a contract in its module's package. sqlc sees them as `internal/cp/reports/store/query/published_views.sql`, which an integration test checks against the database.

**As built in M9a (reports):** `GET /v1/reports/{name}` runs a report from the catalog (`internal/cp/reports/store/reportlist.go`): one SQL query over published views, returned as a typed table (columns and rows), so the CLI, exports and the web UI render any report the same way. `policy.pv_decisions` has `state_since`, when the decision last entered its state (from `decision_events`), for `pending-age`. `blocked-fetches` reads refused requests from the hot ledger; the edge ships the status but not its outcome, so the report joins the version's decision now and says so. `license-inventory` reads `catalog.versions.license` (migration 0035), which the releases job fills where a registry declares a license per version (npm, Cargo, RubyGems); a license change decides nothing again, as no rule reads licenses yet (FR-4.2's license fact is not in the snapshot).

**As built in M9a (top):** `airlockctl top` polls the public API only (status and the report catalog), so it needs no endpoint of its own and shows nothing the API does not; it is a client of the reports, as the M9b web UI will be.

**As built in M9a (archive):**
- The sweep (`internal/cp/ledger/archive`, job `ledger.archive`, every 6 hours) runs only with `ledger.hot` set, which needs `storage.url` and is at least 30 days. A month (UTC) is due once it ended more than `ledger.hot` ago. It is written as one Parquet file (parquet-go, zstd), read back through storage and checked (SHA-256 of the file; row count and a hash of the IDs in order), then recorded in `ledger.archive_segments` and its partition dropped in one transaction that counts the rows again under a lock. Audited as `ledger.archive`. docs/archive.md documents the layout for external readers.
- Ingest refuses events older than `ledger.hot` (when shorter than the 90-day window), so a swept month gets no more events.
- Rehydrating (`POST /v1/ledger/archive/{month}/rehydrate`, job `ledger.rehydrate`) loads a month into its own table, `ledger.rehydrated_YYYY_MM`, not a partition of `usage_events`, so it never becomes hot again (the sweep would move it, and reports would count it twice). `ledger.rehydrations` (migration 0032) tracks state and expiry; the sweep job drops expired copies. `airlockctl ledger retention` shows the settings; they are set in configuration, not through the API.
- The schema above has `archive_segments(period, tier, uri, …)`; as built it is `(period, key, rows, bytes, sha256, ids_sha256, archived_at)`, raw events being the only tier archived.

### 9.1 Ledger volume, tiers and retention

**Where the volume comes from.** The scale problem is not "how many packages" but "how many builds × dependencies". Ephemeral CI runners start with empty caches, so every build re-fetches its whole dependency tree.

| Driver | Example |
|---|---|
| Builds | 50k builds/month |
| Artifacts per build | 300–1,500 (a typical npm app: about 1,000) |
| Raw artifact events | **15–75M/month, roughly 200M–900M/year** |
| Row size, with indexes | About 250 bytes heap + about 150 bytes index ≈ 400 bytes |
| Raw ledger growth | **About 80–350 GB/year** in Postgres |

Postgres can hold this, but at that size several things go wrong for unbounded raw history:

- vacuum and index maintenance costs grow
- backups and restores get slow
- "who ever used X" scans touch every partition
- the operational cost of the database is dominated by data nobody queries day to day

Almost all queries need **which project or build used which version, and when**, not every individual fetch.

**Tiers.** Each tier has its own retention setting. The defaults never delete data, only move it.

| Tier | Contents | Size driver | Retention setting (default) |
|---|---|---|---|
| **Hot raw events** (`usage_events`, monthly partitions) | Every fetch: time, identity, IP, cache hit/miss, decision revision | builds × deps | `ledger.hot` (90 days) |
| **Archive** (Parquet in object storage, one file set per month, listed in `archive_segments`) | Hot partitions past their window, exported then dropped | Compresses about 10–20× | `ledger.archive` (forever) |
| **Build manifests** (`build_manifests`) | One row per build: sorted, delta-encoded version IDs (observed and declared). About 1–3 KB per build. | builds | `ledger.builds` (forever) |
| **Usage summary** (`usage_summary`) | One row per project × version: first and last seen, build count, last build | projects × versions (about 1M rows) | `ledger.summary` (forever) |
| **Daily rollups** (`usage_daily`) | Metadata and artifact counts per identity × package × day | Moderate | `ledger.daily` (2 years) |

At target scale, build manifests and the usage summary together grow by only a few GB per year. That growth is what keeps FR-3.4 fast over all history:

- **"Who used X?"** is an indexed lookup in `usage_summary`.
- **"Which builds?"** decodes the manifests of the matching projects' builds within the time range.
- **Build SBOMs** are reproducible from `build_manifests` plus the catalog. Raw events are never needed for them.

**Archive access.** Archived periods are used in three ways:

1. **Export:** the archive files are the export, handed out through signed URLs.
2. **Rehydrate:** `airlockctl ledger rehydrate 2027-03` re-imports a month into a temporary partition for forensic queries, with a TTL.
3. **External query:** the Parquet layout is documented, so DuckDB, Spark or a warehouse can read it directly.

Airlock does not embed a Parquet query engine. In-process DuckDB needs cgo, which conflicts with the pure-Go build.

**Retention as a setting, not a constant.** Every tier's retention is configuration, exposed through `airlockctl ledger retention show|set` and audited. The archive sweep is idempotent: it exports, verifies the row count and checksum, records the segment, and only then drops the partition. The only destructive settings are a finite `ledger.archive` or finite `builds`/`summary` values, and those require an explicit confirmation flag.

---

## 10. Cross-cutting concerns

### Security

- TLS everywhere outside loopback.
- Package clients use asserted identity in stage 1, so the data plane must be reachable only from CI networks. Verified identity arrives in stage 2 (§5.3).
- Edges always authenticate to the control plane with edge tokens (mTLS later).
- Snapshots are signed. The signing key lives only in the control plane, the public key is configured on the edge.
- Scanner fetch URLs stay HMAC-signed and internal-only (engine behaviour).
- RBAC roles: `viewer`, `developer` (request approvals, own project views), `approver:<group>`, `policy-admin`, `admin`. **As built in M9b (ADR-0020):** each API operation names the least role a person needs (`internal/cp/api/roles.go`, kept whole by a test against the OpenAPI document); `developer` sees every project, not only its own, as projects have no owners yet. Deciding an approval checks the approver's groups against the request's in the decision's transaction (`policy.ApprovalDecision.MayDecide`).
- Audit log for every mutation.
- Engine `/ui`, `/api` and `/_internal` are not exposed through the edge, except allow-listed paths.

### Observability

- `log/slog` JSON logs carrying `request_id` / `principal` / `decision_id`.
- Prometheus metrics per component. Low-cardinality labels only, never package URLs or principals, which follows the engine's own rule.
- OpenTelemetry tracing later.

### Configuration

- Each binary takes one YAML file plus `AIRLOCK_*` environment overrides, validated at start.
- There is no hidden state. Engine config is generated, never edited.

### Failure modes

| Failure | Behaviour |
|---|---|
| Control plane down | Edges serve from the last snapshot. Events spool. Unknown versions follow `failMode`. Alert on snapshot age. |
| Edge spool full | The edge fails closed on artifact requests (no unrecorded serving) unless `ledger.failOpen` is set. Alerts fire long before this. |
| Engine down | The edge returns 503. Readiness fails. |
| Upstream registry down | Engine serves cached content. Behaviour is unchanged. |
| OSV unreachable | Findings get stale. The status shows feed age. |

### Deployment

- **Dev/single node:** `deploy/compose/` runs Postgres, airlock-cp, airlock-edge, the engine, Forgejo, and optionally Dependency-Track.
- **Production:** Kubernetes. Multiple edge+engine pods share S3 storage and engine Postgres (engine-supported). airlock-cp runs as replicas with leader election via Postgres advisory locks for schedulers.

---

## 11. Engine integration strategy and upstream contributions

**Default stance:** run the upstream release image unmodified. Each gap is tracked as an upstream contribution, with an interim Airlock-side workaround so no milestone is blocked.

| ID | Upstream change | Why | Interim workaround |
|---|---|---|---|
| U1 | Read a trusted principal header (configurable name, trusted-hop only) and write it, with the resolved version package URL, filename, cache hit/miss and content hash, into access-log records. | Exact per-artifact attribution without duplicating ecosystem parsing. The engine docs explicitly invite this ("say so and it can be added"). | Edge-side classifiers for Go, Cargo, PyPI, RubyGems and npm, plus a time-window join with the access log. |
| U2 | Accept the inbound request ID from a trusted hop. | Exact edge-to-engine log join. | Heuristic join (§4.2). |
| U3 | A metadata-time external decision source: a dynamic denylist/allowlist file watch or URL, without a full reload. Optionally an "allowlist mode" that hides versions without an allow decision. | Faster, cheaper snapshot application. A strict mode where unknown versions are hidden, not merely refused. | Render the full config and `proxy reload`. |
| U4 | Structured event stream (artifact served/cached/denied) by webhook or a durable file. | Avoid log tailing. | Tail the JSONL access log. |
| U5 | Private routes for more ecosystems (PyPI by name prefix, Go module prefix, RubyGems; later Maven and OCI), and an option for Cargo `auth-required` in the served `config.json`. | First-party coverage for day-one ecosystems, and Cargo identity. | Edge-level routing, and an edge rewrite of Cargo `config.json`. |
| U6 | Metadata filtering by denylist for more ecosystems: **Go (`@v/list`) and RubyGems (compact index / specs) first**. | Pending and denied versions are hidden rather than refused. | 403 with reason. |

If an upstream change is declined or slow and the workaround is inadequate, Airlock carries it as a **minimal patch series** on a fork, rebased onto each engine release tag. Patches are kept in `third_party/engine/patches/`, built in CI, and tracked in `docs/engine.md`.

**Licence note:** Airlock is **MIT** (PRD §12, D5). The engine is GPL-3.0. Airlock runs it as a separate process and talks to it over HTTP, config files and logs, which keeps Airlock's code independent of it. Rules that follow:

- Never copy engine source into Airlock packages.
- Never import engine packages.
- Any patched engine build is kept in `third_party/engine/`, is GPL-3.0, and has its source published.
- The git-pkgs libraries Airlock imports are MIT.

---

## 12. Testing strategy

| Level | What |
|---|---|
| Unit | Pure packages: classifiers, CEL rule evaluation, decision combination, snapshot rendering, version matching. Table-driven. |
| Contract | Edge ↔ engine: a pinned engine container in CI runs real npm, pip, go and mvn clients through edge and engine. Covers the scanner contract, reload behaviour and access-log field expectations. Fails loudly on engine upgrades. |
| Integration | airlock-cp against a real Postgres (testcontainers or the compose service). Migrations up from empty and from the previous release. |
| End-to-end | A compose stack plus scripted scenarios per milestone. Example: "build token installs lodash → ledger shows build → SBOM contains lodash → inject `MAL-` advisory → revoked within 60 s → install fails with reason". These are the roadmap's exit criteria. |
| Golden | Rendered engine config, SBOM output and report text output, checked against golden files. |

---

## 13. Decision log (ADR summaries)

Full records are in [docs/adr/](adr/README.md). ADR-N here is `docs/adr/000N-*.md`.

| # | Decision | Alternatives | Rationale |
|---|---|---|---|
| ADR-1 | Engine as a separate, pinned, unmodified process. Airlock code never imports engine internals. | Fork and embed. Rewrite. | The engine's `internal/` packages are not importable anyway. Keeps licences separate. Upgrades stay cheap. |
| ADR-2 | Edge sidecar in front of the engine. | Put auth in an ingress (nginx, Envoy) and do everything else in the control plane. | Identity-aware enforcement, offline token validation, admission and event spooling all need a Go process next to the engine. Ingress auth can't produce attributed events. |
| ADR-3 | Signed snapshot pull for control plane → data plane. | Push, or the edge querying the control plane per request. | The data plane survives control-plane outages. Simple and cacheable. |
| ADR-4 | Postgres-only control plane in v1 (job queue included). | Kafka/NATS, ClickHouse. | One dependency. Sufficient at target scale. Revisit if the hot raw-event tier (ADR-14) exceeds about 250M rows. |
| ADR-5 | CEL for rules. | OPA/Rego, custom DSL. | Go-native, type-checked, fast, safe in the data plane. |
| ADR-6 | Decisions as first-class records with states and evidence. | Stateless rule evaluation at request time. | Required for async policy, approvals, audit and explanations. |
| ADR-7 | Usage and SBOM truth = observed ∪ declared, reconciled. | Observed only. | Client caches make observed usage incomplete. |
| ADR-8 | Modular-monolith control plane. | Microservices. | Simpler operation. Clear module boundaries keep agent changes local. |
| ADR-9 | Web UI as server-rendered templates plus htmx. | React SPA. | All-Go codebase, no JS toolchain, simpler for agents. |
| ADR-10 | Integrate with Dependency-Track rather than replicate it. | Build portfolio analytics natively. | Avoids reinventing a mature tool. Native analysis is limited to what the ledger uniquely enables. |
| ADR-11 | Asserted identity first, carried in native credential fields; verified tokens later, in the same fields. | Tokens from day one. Identity in a URL path prefix. | Simplest possible onboarding. A path prefix would be lost when the engine rewrites artifact URLs to its `base_url`. Native fields survive that rewrite and allow a seamless switch to verification. |
| ADR-12 | Org-wide policy only until verified identity exists. | Per-project from the start. | Per-project policy on spoofable identity would let a project claim a laxer policy. |
| ADR-13 | Airlock is MIT-licensed; the engine stays a separate GPL-3.0 process. | GPL-3.0 for Airlock. | Matches the git-pkgs libraries' licence and keeps adoption simple. |
| ADR-14 | Tiered ledger: short hot raw window, Parquet archive, and indefinitely retained compact build manifests and usage summary. Retention is a per-tier setting. | Keep all raw events in Postgres. A fixed retention limit. A columnar store (ClickHouse). | Raw volume scales with builds × dependencies (hundreds of millions of rows per year). The questions people ask only need the compact tiers. Archiving keeps everything without operating a second database. |
| ADR-16 | CI sends build metadata and declared lockfiles to the edge, which parses them and ships them as events (ADR-0016). | CI calls the control plane with a shared token. The edge forwards raw files. | CI already reaches only the edge with asserted identity; no new credential or route, and the event channel stays one kind of small message. |
| ADR-17 | No Airlock time evaluator: approvals and waivers lift the engine's cooldown for what they cover; `scan` moves to M7; release data comes from a swappable source, registries by default and ecosyste.ms opt-in (ADR-0017). | A control-plane time evaluator; age from Airlock's first sighting; ecosyste.ms by default. | One notion of age, the engine's; no third party learns what is used unless the operator chooses it. |
| ADR-18 | M7 integrations: Dependency-Track faked in PR CI and real nightly; ClamAV as the reference scanner (`airlock-clamav`); webhooks signed per Standard Webhooks; VEX affects policy only where a rule asks (ADR-0018). | Real Dependency-Track in PR CI; Trivy; a custom signature header; an org setting that drops not-affected advisories. | PR CI stays offline and fast; malware is what admission scanning is for; receivers get standard verifiers; nothing relaxes enforcement on its own. |
| ADR-19 | Split M9 (M9a data, M9b UI and SSO); store exports and archives through `gocloud.dev/blob`, configured like the engine's `storage.url`; archive as Parquet with `parquet-go` (ADR-0019). | S3 only; filesystem only; compressed JSONL archives. | One storage configuration for operators; no new service in development; columnar archives for external query. |
| ADR-20 | M9b: local accounts and roles, sessions in PostgreSQL, the web UI as an in-process API client; OIDC later (ADR-0020). | OIDC now; one shared password; signed-cookie sessions. | Progress without provider setup; attributed approvals; revocable sessions. |

---

## 14. Repository layout (proposed)

```
airlock/
  cmd/airlock-cp/  cmd/airlock-edge/  cmd/airlockctl/
  internal/
    cp/{api,identity,ledger,catalog,policy,vuln,sbom,connectors,jobs,reports}/
    edge/{gateway,classify,admission,sync,shipper,spool}/
    shared/{purl,snapshot,events,auth,cel,obs,config}/
  api/                 openapi.yaml (source of truth) and the Go package generated from it
  migrations/          SQL, forward-only, numbered; a Go package embedding them
  deploy/compose/  deploy/k8s/
  third_party/engine/  version pin, patches/ (if any), contract tests
  test/e2e/            scenario scripts per milestone
  docs/                PRD, DESIGN, ROADMAP, ARCHITECTURE_STANDARDS, CODING_STANDARDS, ADRs, ecosystems.md
```

Besides its modules, `internal/cp/` holds infrastructure that is not a
module: `app` (startup and serving; with `cmd/airlock-cp`, the composition
root that wires modules together, ARCH-MOD-2), `cpconfig`, `postgres`
(connection and migrations) and `audit`, which owns the `audit` schema and
which every module calls inside its own transactions (ARCH-SEC-6). Each
module's SQL lives in a `query` package beside its store: the `.sql` files
and the code sqlc generates from them, against that module's migrations
only. `internal/edge/` has the same
shape (`app`, `edgeconfig`).

---

## 15. Deferred scope: OS packages and container images (PRD §12, D4)

Both are in scope eventually. The engine already caches them: Debian, RPM, Alpine, Arch and OCI. Policy over them raises questions that do not arise for language packages. These must be answered before they are scheduled:

| Topic | Implication |
|---|---|
| **Metadata is signed** | APT, RPM and APK indexes are signed by the distribution. The engine cannot hide versions without breaking signatures, so denied and pending versions can only be refused (403). This can break `apt upgrade` mid-run instead of steering resolution. Hiding would need Airlock to re-sign indexes with an org key, a significant trust and operations change. |
| **Versions are distro-specific** | `openssl 3.0.13-1~deb12u1` is not upstream `openssl 3.0.13`. Advisory matching must use distro feeds (Debian Security Tracker, Alpine secdb, RHEL OVAL/CSAF), which OSV covers only partly. Backported fixes make naive version matching wrong. |
| **Scale and churn** | One base image upgrade pulls hundreds of packages. Distro mirrors refresh daily. Approval-style policy is impractical, and policy must work at the level of "snapshot of a distro release", not individual packages. |
| **Container images are composite** | An image is a manifest of layers, each holding OS and language packages. Its "identity" is a digest, and tags are mutable. Meaningful policy needs image SBOMs (from Syft or Trivy) and attestations (cosign/SLSA), not just name and version rules. Decisions bind to digests, with tag resolution recorded. |
| **Attribution** | Image pulls happen in CI (build stages) and in clusters (runtime). Runtime pulls are out of scope (PRD non-goals), but cluster nodes may share the proxy. Identity for container runtimes uses `docker login` / `imagePullSecrets`, and Docker needs a token endpoint at the edge. |
| **Engine maturity** | Denylist support exists for OCI digests and tags, and APT version pinning exists. Cooldown is not supported for OS ecosystems. |

**A likely first step, once scheduled:** cache plus ledger plus vulnerability reporting for base images only (observe, no blocking). Next, digest-pinned allow decisions for base images. Then OS-package policy at the level of distro snapshots.

