# Airlock: Roadmap

| | |
|---|---|
| Status | Draft v0.3 (PRD §12 decisions D1–D7 applied) |
| Date | 2026-12-21 |
| Companion docs | [PRD.md](PRD.md), [DESIGN.md](DESIGN.md) |

## Scope baseline

These decisions are recorded in PRD §12.

- **Policy:** org-wide (D1). Per-project policy comes in M11.
- **Clients:** CI only (D2). Developer laptops come in M13.
- **Day-one ecosystems:** Go, Cargo, PyPI, RubyGems and npm (D3). The others the engine supports are added through the ecosystem expansion track.
- **OS packages and containers:** deferred (D4). M14 starts with a discovery step.
- **Licence:** MIT (D5).
- **Identity:** asserted (named, unverified) to start (D6). Verified identity comes in M10.
- **Forgejo:** joins in M8 with first-party packages, not in M0 (D7).

## Operating rules (apply to every milestone)

1. **Always working.** `main` always builds, passes tests and passes the e2e suite. `make up` always gives a working stack. Each milestone ends with its exit criteria automated in `test/e2e/` and an acceptance demo (rule 9).
2. **Thin vertical slices.** Each milestone delivers a user-visible capability end to end: data plane, then control plane, then CLI. Nothing is built "for later" without a consumer in the same milestone.
3. **Monitor before enforce.** Any new blocking behaviour ships first in monitor mode and is switched on by configuration.
4. **Forward-compatible interfaces.**
   - Snapshot and event schemas are versioned from M2.
   - Database migrations are forward-only from M2.
   - Data plane / control plane N-1 version skew is tolerated from M4.
5. **The CLI grows with each milestone.** Every new capability gets an `airlockctl` view (text plus `--output json`). Text dashboards are never "a phase".
6. **Docs move with code.** Update DESIGN.md where reality diverged, add an ADR for each new decision, and keep `docs/ecosystems.md` current (from M2).
7. **Agent-sized work.** Milestones are broken into issues of at most about 500 lines of change, each with a written acceptance test.
8. **All five day-one ecosystems in every e2e scenario** unless a milestone says otherwise. Gaps are recorded in `docs/ecosystems.md`, not silently skipped.
9. **Accepted by demo.** The project owner accepts a milestone by running `demo/mN.sh` and watching it, not by reading code. The demo:
   - says in plain language what the milestone promises, then shows it working through the real interfaces (package clients, `airlockctl`, the API, the UI), never test internals;
   - checks each claim as it goes and ends with a pass/fail summary, exiting non-zero on any failure;
   - starts from a clean stack, and keeps the stack running afterwards with suggestions for trying it by hand;
   - keeps the settings worth changing (packages, projects, policies) at the top of the script;
   - runs against the public registries by default, and in CI on the fixture registry (`DEMO_UPSTREAM=fixtures`). Earlier milestones' demos stay in CI and must keep passing.

   The demo is written with the milestone's first slice and grows with it; a milestone is not done until it passes. See [demo/README.md](../demo/README.md).

Sizes are relative: S ≈ 1 week, M ≈ 2–3 weeks, L ≈ 4+ weeks. They assume agent-driven implementation with human review.

**Control-plane API access before M9:** a single admin API token from configuration. Human SSO and RBAC arrive in M9.

---

## M0: Foundations and walking skeleton (S)

**Goal:** a reproducible stack in which packages are cached through the stock engine, plus the scaffolding agents will work in.

**Scope**
- Repository scaffolding (DESIGN §14):
  - Go module, `cmd/` stubs, Makefile, golangci-lint
  - CI workflow: lint, unit and e2e
  - MIT `LICENSE`
- `deploy/compose/`: the engine (pinned image digest) and Postgres. A fixture overlay points the engine at `test/fixtureregistry`; `UPSTREAM=public` uses the real registries. Forgejo joins the stack in M8, its first consumer.
- `third_party/engine/VERSION` pin, and `docs/engine.md` describing the engine features used.
- e2e harness: containerized clients (npm, pip, go, cargo, bundler) install a fixed set of packages through the engine.
- `test/fixtureregistry`: a Go server with static fixture packages for the five day-one protocols, with controllable publish times. PR CI never depends on public registries (ARCH-TEST-2). A nightly job runs the e2e suite against the real registries.
- `internal/archtest`: an import-rule test enforcing ARCHITECTURE_STANDARDS §3. Extract ADR-1 to ADR-14 into `docs/adr/`.
- Agent guidance documents: **ARCHITECTURE_STANDARDS.md, CODING_STANDARDS.md, CLAUDE.md/AGENTS.md** (see "Next documents" below).

**Exit criteria**
- `make up && make e2e` passes locally and in CI for all five ecosystems.
- `demo/m0.sh` (rule 9) shows the installs, the upstream fetch and the cache hit, and passes.
- On a second install from an empty client cache, the engine's artifact cache-hit counters (`/metrics`) rise and its miss counters do not.

**Value:** CI can already point at a caching proxy.

---

## M1: Edge gateway with asserted identity (M)

**Goal:** every request names its project, and optionally its build.

**Scope**
- `airlock-edge gateway`: a reverse proxy in front of the engine.
  - Extracts identity per ecosystem (DESIGN §5.2) using the `<project>[~<build>]` grammar.
  - Requests with no identity get a 401 whose body explains how to configure the client. The `allowAnonymous` rollout flag admits them instead.
  - Hides the engine's admin surfaces (`/ui`, `/api`, `/_internal`).
  - Rewrites Cargo `config.json` to add `auth-required: true`.
- Edge request log (JSONL) records: request ID, identity, source IP, method, path, status, bytes and duration.
- `airlockctl setup <ecosystem> --project P [--build B]` and `airlockctl ci env` print the client configuration.
- A CI pipeline template example (`deploy/examples/`) for Forgejo Actions.

**Exit criteria**
- e2e: installs with an identity succeed for all five ecosystems.
- e2e: in the edge log, every request (metadata and artifacts) carries the identity. This specifically checks that npm tarballs, pip files, Go zips, crates and gems keep their credentials after the engine's URL rewrite.
- e2e: installs without an identity fail with an explanatory 401. (npm is answered with a 403, the only status whose body it shows; pip shows no body at all. See docs/ecosystems.md.)
- Benchmark: added p99 latency on a cache hit is under 5 ms (`make bench`, part of `make e2e`).

**Value:** attributable access (FR-2.1, FR-2.2, FR-2.3, FR-2.5).

---

## M2: Control plane skeleton and usage ledger (L)

**Goal:** a durable history of who fetched what (G3), with a real control/data plane split.

**Scope**
- `airlock-cp`: API server (OpenAPI-first), Postgres, migrations, audit log and admin token. (The jobs queue moved to M3, where its first users are; owner decision, 2026-12-23.)
- `identity`:
  - orgs and the project registry
  - builds, created automatically from `<project>~<build>`
  - edge principals with edge tokens
- **Snapshot v1** (signed, pulled by the edge, last good copy persisted):
  - identity mode
  - registered projects, for the optional `requireRegisteredProject` check
- **Edge classifiers** for Go, Cargo, PyPI, RubyGems and npm. Each maps an artifact path to a package URL, version and filename, with table-driven tests.
- **Shipper:** tails the engine access log and joins it with edge records, writes to a durable spool, and calls `POST /v1/dataplane/events`. Ingest is idempotent.
- `ledger`:
  - partitioned `usage_events` (including source IP), `usage_daily`, and the compact tiers from day one: `usage_summary` and `build_manifests` (DESIGN §9.1)
  - retention settings exist, with no pruning yet. Default: keep everything in hot storage until the archive ships in M9.
  - `GET /v1/packages/{purl}/users`
  - an anomaly flag for an identity seen from a new network
- `catalog`: package, version and artifact records upserted from events.
- CLI: `airlockctl status`, `project list|show|create`, `build list|show`, `package users <purl>` and `usage`.
- `docs/ecosystems.md` v1, with a column per capability for each day-one ecosystem.
- **Upstream track:** U1 and U2, drafted and tracked in #25 and #24, to be raised with the engine's maintainer (owner decision, 2026-12-23: track here, discuss before filing).

**Exit criteria**
- e2e: a build installs lodash → within 30 s, `airlockctl package users pkg:npm/lodash` lists the project, build, version and time. The same holds for one package per ecosystem.
- e2e: stop `airlock-cp` → cached installs still succeed → restart → no events are lost and none are duplicated.
- e2e: with `requireRegisteredProject` on, a typo'd project name is rejected within 60 s of the setting changing.

**Value:** "Which projects and builds use X?" is answerable (FR-2.4, FR-3.1, FR-3.3, FR-3.4, FR-9.1, FR-9.2).

---

## M3: Native vulnerability reporting (M)

**Goal:** vulnerability reports for any project, build or package, from the ledger. This milestone is passive and adds no blocking.

**Scope**
- `vuln`:
  - OSV bulk bootstrap plus incremental sync (`modified_id.csv`) for the five ecosystems, via `git-pkgs/vulns`
  - processing of withdrawals and modifications
- Matching (`git-pkgs/vers`) produces findings, triggered by advisory changes and new catalog versions.
- `jobs`: the durable Postgres-backed queue (DESIGN §4.3, ARCH-ASYNC-1..3), moved here from M2 because the OSV sync and matching are its first users. It covers retries, scheduling, idempotency keys, a one-replica scheduler (advisory-lock leader), and failed jobs in `airlockctl status`.
- Reports cover project, build, package and org-wide views, plus "affected projects for advisory X".
- Outbound webhook v1: `finding.created` and `finding.resolved`.
- CLI: `airlockctl vulns [--project|--build] [--severity]` and `airlockctl advisory affected <id>`, with text, JSON and CSV output.

**Exit criteria**
- e2e: installing a known-vulnerable version → `airlockctl vulns --project P` lists it.
- e2e: a fixture advisory → a finding and a webhook within one sync cycle.
- e2e: withdrawing the advisory resolves the finding.

**Value:** FR-5.1, FR-5.2, FR-5.3, FR-5.4.

---

## M4: Policy v1: real-time rules, org-wide, monitor then enforce (L)

**Goal:** policy that governs the packages in use. This milestone covers the synchronous part of G2.

**Scope**
- `policy`:
  - YAML policy documents, compiled and type-checked as CEL
  - decision records and events, with `allowed`/`denied` states
  - shadow (monitor) decisions
- **Snapshot v2** adds compiled rules, denied decisions, an advisory index (`MAL-` and severity) and cooldown derived from `require.age`.
- **The edge renders the engine config:** the denylist (with reason and decision ID), cooldown, and its own registration as the admission scanner. It then runs `proxy reload` and verifies the result.
- **Admission endpoint** in the edge: implements the engine's scanner contract, evaluates locally, and emits `admission.notice`.
- Revocation path: advisory → decision → snapshot → denylist → 403 on cached artifacts.
- Starter rules:
  - deny `MAL-` (enforce)
  - deny critical CVEs (monitor)
  - 72 h cooldown (enforce), which works for all five ecosystems
- Dry run: `POST /v1/policies:dryRun`.
- CLI: `airlockctl policy apply|diff|dry-run`, `decision show` and `why <purl@v>`.
- `docs/ecosystems.md`: records that Go and RubyGems refuse denied versions with a 403 rather than hiding them (U6).
- N-1 compatibility tests between the planes.

**Exit criteria**
- e2e, per ecosystem: a `MAL-` fixture for a cached version → the install fails within 60 s with a 403 naming the advisory and the decision ID. Removing the fixture restores access.
- e2e: npm, PyPI and Cargo resolve to the previous version when the newest is denied.
- e2e: a monitor-mode rule never blocks, and `airlockctl why` shows the shadow decision.
- e2e: with the control plane down, `failMode` governs never-seen versions and cached allowed versions keep working.

**Value:** FR-4.1, FR-4.2, FR-4.4, FR-4.5, FR-4.6, FR-4.9, FR-5.6.

---

## M5: Builds and SBOMs (M)

**Goal:** per-build SBOMs and reconciliation (G4). Builds have already been attributed since M2.

**Scope**
- Build metadata (commit, branch, pipeline URL, start and end times) and declared files go through the edge, `PUT /airlock/v1/build` and `PUT /airlock/v1/build/declared` (ADR-0016, replacing a control-plane `POST`/`PATCH /v1/builds`).
- Declared SBOM and lockfile upload (`git-pkgs/manifests`, `git-pkgs/sbom`) for `package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`, `go.sum`, `Cargo.lock`, `poetry.lock`/`uv.lock`/`requirements.txt` and `Gemfile.lock`. Reconciliation runs on upload.
- SBOM export for builds and projects as CycloneDX 1.6 and SPDX 2.3, with `airlock:*` annotations.
- Build vulnerability report (reuses M3).
- `airlockctl ci begin|end`: wraps build metadata plus the declared-SBOM upload.

**Exit criteria**
- e2e: two builds with different lockfiles → each SBOM contains exactly its own fetches.
- e2e: a dependency served from a warm client cache is reported as declared-not-observed.
- e2e: the build vulnerability report equals the project report restricted to that build's components.

**Value:** FR-2.6, FR-3.5, FR-6.1, FR-6.2, FR-6.3.

---

## M6: Policy v2: approvals, waivers and pre-evaluation (L)

**Goal:** policy that waits for a person. This completes G2. The engine's cooldown stays the only notion of age, and `scan` is M7 (ADR-0017).

**Scope**
- The `pending` state, and the `require` effect with `approval`.
- Pending versions are rendered to the denylist with "pending approval …; ask with …". npm, PyPI and Cargo hide them; Go and RubyGems answer with a 403.
- Approval requests, deduplicated per version, with webhook notifications. An approval also lifts the version's cooldown.
- Waivers: scoped, expiring and justified, with an expiry warning. Waiving an age rule lifts cooldown for what the waiver covers.
- Re-evaluation when waivers expire.
- **Release data:** publish times and new versions of packages in use, through a swappable source (registries by default, ecosyste.ms opt-in).
- **Pre-evaluation:** new upstream versions of packages in use are decided during the cooldown window, so their approval requests open before a build asks.
- CLI: `airlockctl pending`, `approve|deny`, `waiver add|list|revoke` and `request <purl@v>`; `why` says when cooldown ends.
- Approver identity: an approver is an admin-token holder until M9, and in the meantime the audit log records the name the approver supplies.

**Exit criteria**
- e2e: an approval-required package goes pending → `approve` → the install succeeds within 60 s.
- e2e: an approval lifts one version's cooldown, and `why` shows when the cooldown would have ended.
- e2e: when a waiver expires, the previous effective state is restored and an event fires.
- e2e: a new upstream release of a package in use is decided, with its approval request open, before any build fetches it.

**Value:** FR-4.3, FR-4.7, FR-4.8, FR-4.10, FR-4.11.

---

## M7: Third-party scanner integration (M)

**Goal:** external tools both consume Airlock's data and contribute findings to it (G6). Nothing an integration says relaxes enforcement on its own (ADR-0018).

**Scope**
- Outbound webhooks are generalized: several endpoints with event filters, every event type (plus `decision.changed` and `scan.verdict`), retries, and Standard Webhooks signing.
- `POST /v1/findings:ingest` accepts CycloneDX VEX/VDR, SARIF and OSV JSON. Findings keep their source and are merged by advisory alias; `airlockctl vulns --source`.
- VEX statements (`airlockctl vex`), applied in reports, and in policy where a rule asks for them.
- Dependency-Track connector: maps projects and branches, pushes build SBOMs, and pulls findings and analysis decisions. Faked in PR CI; a nightly job runs against the real server.
- Artifact scanners:
  - the admission fan-out mode, which records scanner verdicts as evidence
  - the `scan` requirement, with rescans through edge-signed artifact links (moved from M6, ADR-0017)
  - a reference ClamAV adapter (`airlock-clamav`)

**Exit criteria**
- e2e: a build SBOM appears in Dependency-Track, and a Dependency-Track finding appears in `airlockctl vulns --source dtrack`.
- e2e: a fixture scanner blocks a first fetch, and its evidence shows in `airlockctl why`.

**Value:** FR-5.5, FR-7.1, FR-7.2, FR-7.3, FR-7.4.

---

## M8: First-party packages via Forgejo (M)

**On hold (2026-12-25).** The pinned engine routes first-party npm to Forgejo, but not PyPI, Cargo, Go or RubyGems (spike findings in issue #78). The owner will discuss the engine routes (U5) with its maintainer before M8 goes ahead; M9a comes first.

**Goal:** first-party packages are served and governed like any other package (G7).

**Scope**
- First-party namespace config for the five ecosystems, using the per-ecosystem mechanism chosen from DESIGN §6.6:
  - engine routes or named repositories where they exist (npm, Cargo)
  - edge-level routes where they don't (PyPI, Go, RubyGems), unless U5 has landed
- Forgejo in `deploy/compose/`, seeded with a test organization and token.
- Forgejo webhook receiver and provenance capture (`git-pkgs/forge`).
- A first-party policy set: no cooldown, provenance required, scan required.
- A first-party flag in the catalog, SBOMs and reports.
- Dependency-confusion tests for each ecosystem.
- **Upstream track:** U5.

**Exit criteria**
- e2e, per ecosystem: publish to Forgejo → webhook → allowed with provenance → a project installs it through Airlock → the SBOM marks it first-party with repository and commit.
- e2e: a public decoy with a first-party name is never served.

**Value:** FR-1.5, FR-8.1, FR-8.2, FR-8.3, FR-8.4.

---

## M9: Dashboards, exports and web UI (M→L)

**Split (ADR-0019):** **M9a** is exports, the ledger archive, the report catalogue and `airlockctl top`, with the archive round trip and the export exit criterion. **M9b** is the web UI with local accounts and RBAC (ADR-0020; OIDC in M10), with the page and UI-approval exit criteria. Each is accepted with its own demo; both were accepted on 2026-12-25. Exports and the archive are stored through `gocloud.dev/blob` with the engine's `storage.url` forms, and archives are Parquet.

**Goal:** the control plane's analysis and visibility surface (G8).

**Scope**
- Export jobs: CSV and JSONL of the ledger, decisions, findings and SBOM bundles, delivered through signed download URLs.
- **Ledger archive** (FR-3.6): an idempotent monthly sweep (export Parquet, verify, record segment, drop partition), per-tier retention settings, `airlockctl ledger retention` and `ledger rehydrate`. The exit criteria include a round trip: archive a fixture month, rehydrate it, and check that row counts and checksums match.
- Report catalogue:
  - usage by project and ecosystem
  - version drift
  - pending-queue age
  - exposure over time
  - licence inventory
  - blocked-fetch explanations
- `airlockctl top`: a live text dashboard.
- Web UI (`html/template` + htmx), read-only first. Then approve, deny and waive actions.
- Local accounts (a users file with bcrypt hashes) and RBAC replace the admin token for people; approvals in the UI are attributed to the signed-in approver and checked against the rule's group (ADR-0020). **OIDC moves to M10** (owner, 2026-12-25).

**Exit criteria**
- e2e: every page renders from fixture data.
- e2e: a UI approval unblocks an install.
- e2e: export row counts match the API.

**Value:** FR-9.3, FR-9.4, FR-9.5. Completes FR-9.1.

---

## Field trial (after M9b)

Milestones pause after M9b while Airlock runs on real projects, on the owner's network: self-host packaging, dogfooding, real-world clones and a long-running Renovate test. See [FIELD_TRIAL.md](FIELD_TRIAL.md). Running the edge inside each CI job is future work (issue #99).

---

## M10: Verified identity (M)

**Goal:** close the spoofing gap. Identity stage 2 (DESIGN §5.3).

**Scope**
- Project tokens (issue, rotate, revoke). Token hashes and the revocation list travel in the snapshot.
- Build tokens: short-lived ed25519 JWS, verified at the edge from JWKS in the snapshot.
- Per-project `identity.mode: asserted | verified`, then an org-wide "verified required" switch.
- The same wire format as stage 1. Clients only add a secret (the password field, or a token value in place of the name).
- Optional: CI OIDC exchange, if Forgejo Actions (or the CI in use) issues OIDC tokens.
- Human sign-in with OIDC (moved from M9b, ADR-0020): another way to get the same session, roles mapped from claims, tested against a fake provider in the repository; a setup checklist for a real provider.
- Migration tooling: `airlockctl identity audit` lists projects still on asserted identity, with their last-seen time.

**Exit criteria**
- e2e: a verified project's installs fail with the wrong secret and succeed with the right one.
- e2e: a revoked token is rejected within 60 s.
- e2e: asserted projects keep working until the org-wide switch is turned on.

**Value:** FR-2.7. Prerequisite for M11.

---

## M11: Per-project policy (M)

**Goal:** project-scoped policy overrides (FR-4.12), for example stricter rules for production services or exemptions for a research sandbox.

**Scope**
- Policy `scope.projects` / project selectors (labels), with decisions keyed by scope.
- Enforcement at the edge gateway using verified identity. The engine's admission and denylist stay org-wide, as the baseline floor (DESIGN §6.2).
- Project-scoped waivers and approvals.
- Dry run and reports by scope.

**Exit criteria**
- e2e: the same version is allowed for project A and refused for project B, with the explanation naming B's policy.

---

## M12: Production hardening (L; items may land earlier)

- Multiple edge and engine pairs with shared S3 and engine Postgres, plus `airlock-cp` replicas with scheduler leader election.
- Delta snapshots, size and performance limits, and load tests against NFR-3.
- Warehouse sync of archive segments (FR-9.6). Load test of the ledger at about 900M events/year against FR-3.4.
- mTLS between planes, and rotation of signing keys.
- Backup and restore runbooks, and an engine upgrade runbook based on the contract suite.
- Cache pre-warming from SBOMs (FR-1.6).

---

## M13: Developer laptops (M)

**Prerequisites:** M10 (verified identity) and M9 (SSO).

- Personal identities via `airlockctl login` (an OIDC device flow) that writes package-manager configs, with an optional project tag.
- Guidance and tooling for client cache behaviour. Ledger reports mark laptop usage as "observed, partial".
- Privacy controls: retention period for personal usage, and aggregation for reports.

---

## M14: OS packages and container images (discovery, then L)

Start with the discovery step described in DESIGN §15: answer the signed-metadata, distro-advisory and image-identity questions, and write an ADR. The likely first delivery is observe-only for base images: cache, ledger and vulnerability reports from image SBOMs. Digest-pinned allow decisions follow.

---

## Parallel track A: upstream engine contributions

None of these blocks a milestone. Each has an interim workaround, described in DESIGN §11.

| ID | Contribution | Open in | Replaces workaround in |
|---|---|---|---|
| U1 | Trusted principal header, plus package URL, hit/miss and hash in the access log | M2 | M2 classifiers and join |
| U2 | Inbound request ID from a trusted hop | M2 | M2 heuristic join |
| U3 | Dynamic denylist source; optional allowlist (strict) mode | M4 | Full config render + reload |
| U4 | Structured event output | M4 | Log tailing |
| U5 | Private routes for PyPI prefix, Go and RubyGems; Cargo `auth-required` option | M8 (or M1, for Cargo) | Edge routes and Cargo rewrite |
| U6 | Denylist metadata filtering for Go and RubyGems | M4 | 403 with reason |

## Parallel track B: ecosystem expansion

After M4, add one engine-native ecosystem at a time. Likely next are Maven, NuGet, Composer, Hex and pub. Each one needs:

- an edge classifier and identity mechanism
- e2e client coverage
- OSV matching verification
- a `docs/ecosystems.md` row

An ecosystem is "supported" only when it passes the same e2e scenarios as the day-one five.

---

## Dependency graph

```
M0 ─► M1 ─► M2 ─┬─► M3 ─► M4 ─┬─► M6 ─► M9 ─► M10 ─► M11
                │             ├─► M7           │
                └─► M5        └─► M8           └─► M13
M12 hardening: continuous after M4.   M14: after M4, discovery any time.
Track A from M2.   Track B after M4.
```

**Possible reorderings that keep the stack always working:**

- M8 (Forgejo) before M5, if first-party packages drive adoption.
- M5 before M4, if SBOM compliance is more urgent.
- M10 earlier, if the asserted-identity risk becomes unacceptable. It has no dependency beyond M2.

---

## Next documents (written in M0, before feature code)

1. **ARCHITECTURE_STANDARDS.md** covers:
   - plane boundaries and allowed calls
   - module boundaries in `airlock-cp` (no cross-module table access)
   - interface-first rules (OpenAPI/JSON Schema as the source of truth)
   - schema versioning and compatibility
   - failure-mode conventions
   - when to write an ADR
   - engine integration rules: no engine code or imports (MIT/GPL boundary), and upstream first
2. **CODING_STANDARDS.md** covers:
   - Go version and toolchain, and lint config
   - package layout and naming
   - errors, `context`, `slog` fields and metric label rules
   - testing: table-driven, golden files, fake clock, no sleeps
   - SQL and migration conventions
   - dependency admission (prefer the stdlib and git-pkgs MIT libraries)
   - security rules
   - commit and PR conventions
3. **CLAUDE.md / AGENTS.md** is the agent entry point. It covers:
   - how to run the stack and tests
   - the definition of done (tests, docs, e2e updated, `make check` green)
   - what not to change without a human: released migrations, snapshot and event schemas, and the engine pin
