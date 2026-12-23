# Airlock: Product Requirements Document

| | |
|---|---|
| Status | Draft v0.2 (scope decisions of 2026-12-21 applied, see §12) |
| Date | 2026-12-21 |
| Companion docs | [DESIGN.md](DESIGN.md), [ROADMAP.md](ROADMAP.md) |

## 1. Summary

Airlock is the one route by which a development organization's builds and developers get third-party and first-party packages. It is built on the [git-pkgs proxy](https://github.com/git-pkgs/proxy) (the "engine"), a caching proxy for 25+ package ecosystems. Around the engine, Airlock adds:

- **identity**: every fetch is attributed to a project, build or person
- **policy**: what may be used, decided in real time or asynchronously
- **a historical ledger**: every version every project and build has used
- **continuous vulnerability analysis**: of everything in the ledger
- **integrations**: third-party scanners and a first-party registry (Forgejo)

A **control plane** decides and reports. A **data plane** serves bytes and enforces decisions. The two are cleanly separated.

## 2. Problem

Organizations pull thousands of open-source packages from public registries, usually with no central record of what was pulled, by whom, or under what rules. This leaves several problems:

- **No inventory.** When an advisory or malware report lands, "who is affected?" takes days of grepping lockfiles, if it can be answered at all.
- **No admission control.** Malicious versions are often consumed within minutes of publication. Organizations cannot stop a version until it has aged, been scanned or been approved.
- **Policy is unevenly enforced.** Policy lives in wikis and CI linters that each repository implements differently, or not at all.
- **Build provenance is weak.** Producing an accurate SBOM for a specific build means trusting whatever tool ran in that build.
- **First-party packages are second-class.** They are often published to a separate registry, outside the controls applied to third-party code, and are exposed to dependency-confusion attacks.

## 3. Goals

| # | Goal |
|---|------|
| G1 | Every package that development uses is served from, and cached by, Airlock. |
| G2 | Every package version is subject to policy. That policy can be enforced at fetch time, and can also depend on offline analysis, human approval or elapsed time. |
| G3 | Airlock keeps a durable, queryable history of which identity (project, build, person) fetched which package version, and when. |
| G4 | Airlock can produce an SBOM for any build or project, and a vulnerability report for any build or project, at any time, against current advisory data. |
| G5 | Vulnerability status is re-evaluated continuously as advisory data changes, not only at fetch time. |
| G6 | Third-party scanners can consume Airlock's SBOMs, and their findings can flow back into Airlock. |
| G7 | First-party packages published to the org's registry (Forgejo) are served and governed like any other package, carrying first-party provenance. |
| G8 | A control plane manages and observes the system, separate from the data plane that serves packages. It offers text dashboards first and a web UI later, plus data exports for analysis. |

## 4. Non-goals (for v1)

- **Replacing the engine's protocol work.** Airlock does not reimplement registry protocols. Ecosystem support comes from the engine and from upstream contributions to it.
- **Replacing a general-purpose artifact repository.** Airlock does not host build outputs or release binaries, beyond what the engine's hosted/generic features already offer.
- **Runtime or deployment security.** Admission control for running workloads, such as Kubernetes admission, is out of scope.
- **Being a vulnerability database.** Airlock consumes advisory feeds such as OSV. It does not author advisories.
- **Secrets scanning, SAST of first-party source, and license compliance adjudication.** License is collected as a fact that policy can use. Legal review workflows are out of scope.
- **Multi-tenant SaaS.** v1 serves a single organization, possibly with many teams.
- **Developer laptops.** v1 governs CI only. Laptops are a later phase (see §12, D2).
- **Policy for OS packages and container images.** Deferred (see §12, D4). The engine can still cache them if an operator enables them.
- **Verified (secret-based) identity in the first release.** v1 starts with *asserted* identity. Verification comes later (see §12, D6).

## 5. Personas

| Persona | Needs |
|---|---|
| **Platform / security engineer** (operator) | Deploy, configure upstreams, write policy, see health, respond to incidents ("are we exposed to X?"). |
| **Developer** | `npm install` / `go build` / `pip install` just work. When something is blocked, a clear reason and a path to resolution (request approval, use another version). |
| **CI system** (non-human) | Authenticate as a project/build with minimal setup. Get deterministic results. |
| **Approver** (security reviewer, tech lead) | A queue of pending requests with the evidence needed to decide. Decisions are recorded and expire. |
| **Auditor / compliance** | SBOMs per build and release. Evidence of which policy applied when. Exportable history. |
| **Third-party tool** (scanner, SIEM, data warehouse) | Machine-readable SBOMs, events and exports, plus an API for pushing findings back. |

## 6. Review of the original requirements

The original brief is sound. These notes sharpen it and inform the requirements below.

1. **The engine already covers a lot.** `git-pkgs/proxy` (the `git-pkgs` GitHub org, not `andrew/git-pkgs`) already provides:
   - caching for 25+ ecosystems
   - version cooldown
   - a static denylist (with VERS ranges and reasons)
   - a pre-cache artifact scan gate (block/monitor scanners over a small HTTP contract)
   - hosted packages (npm, Composer, generic)
   - private package routes (dependency-confusion-safe)
   - SBOM-based project inventory
   - OSV-backed enrichment
   - an access log

   Airlock should **compose** these features rather than rebuild them.
2. **The engine lacks what Airlock exists to add:**
   - inbound authentication and identity (its docs say per-project attribution "is not currently read")
   - durable usage history (its analytics page says "no history is kept")
   - policy states other than allow/deny (no *pending*, approval or waiver lifecycle)
   - continuous re-evaluation of already-cached packages
   - build-level SBOMs from observed traffic
   - a control/data plane split (it is one process driven by a config file)
3. **"Every version used" needs a definition.** The proxy only sees fetches that reach it. Client-side caches (`~/.npm`, `~/go/pkg/mod`, persistent CI caches) hide reuse. Airlock therefore records two sets and reconciles them:
   - **observed usage**: what this identity fetched through Airlock
   - **declared usage**: a lockfile or SBOM the build submits

   For trustworthy per-build SBOMs, builds should run with clean dependency caches, or must submit a declared SBOM.
4. **Pending policy needs client-visible semantics.** If a version is awaiting approval, the client must see something deterministic. Airlock hides pending versions from metadata where the ecosystem allows, so resolvers pick an older allowed version, as cooldown does. Where it cannot hide them, it refuses the artifact with a reason and a request ID.
5. **Decisions should bind to immutable identity.** A decision applies to a package URL plus version plus artifact digest, not just a name and version. This covers mutable OCI tags, republished artifacts and differing builds of one version.
6. **Advisory data is noisy.** OSV withdrew 157 automated malware reports in 2026. Policy must distinguish confidence levels. Revocations must be reversible and audited. Withdrawals must be processed, not only additions.
7. **Scope questions were resolved on 2026-12-21** (§12): org-wide policy first, CI only, five day-one ecosystems, OS packages and containers deferred, MIT licence, asserted identity first.

## 7. Functional requirements

Priorities: **P0** is needed for the first production use. **P1** is needed for v1. **P2** is later.

### 7.1 Caching and serving (data plane)

| ID | Requirement | Pri |
|---|---|---|
| FR-1.1 | Serve and cache packages for the **day-one ecosystems: Go modules, Cargo (crates.io), PyPI, RubyGems and npm**. Long term, every ecosystem the engine supports natively is in scope. Each is added one at a time with its own conformance tests. | P0 |
| FR-1.2 | Serve cached, allowed packages when upstream registries are unavailable. | P0 |
| FR-1.3 | Serve cached, allowed packages when the control plane is unavailable, using the last known policy snapshot. | P0 |
| FR-1.4 | Verify artifact integrity (upstream digest, then stored SHA-256) on every serve. (Provided by the engine.) | P0 |
| FR-1.5 | Never serve a first-party namespace from a public upstream (dependency-confusion protection). | P0 |
| FR-1.6 | Support pre-warming the cache from an SBOM or a PURL list. (The engine's mirror API.) | P2 |

### 7.2 Identity and attribution

| ID | Requirement | Pri |
|---|---|---|
| FR-2.1 | Every package request carries an identity. Requests without one are rejected with a message explaining how to configure the client. A rollout flag can admit identity-less requests, recorded as `anonymous`. | P0 |
| FR-2.2 | **Asserted identity (v1):** the client names its project, and optionally its build, in the ecosystem's native credential field (a basic-auth username or a token value). Airlock records the name but does not verify a secret. The source IP is recorded alongside it for anomaly detection. | P0 |
| FR-2.3 | **Build annotation:** an identity of the form `<project>~<build>` (for example `payments-api~build-0123`) attributes every fetch to that build, with no separate API call. | P0 |
| FR-2.4 | Projects are registered in the control plane. Edges can optionally reject identities that name unregistered projects, which catches typos. | P1 |
| FR-2.5 | Deliver identity through each day-one ecosystem's native mechanism: `.npmrc` auth, pip index URL userinfo, `.netrc` for Go, Bundler credentials, and a Cargo registry token. | P0 |
| FR-2.6 | Provide an explicit build-session API (open build, attach metadata, upload declared SBOM, close build) as an optional complement to annotated identities. | P1 |
| FR-2.7 | **Verified identity (later):** per-project secret tokens and short-lived build tokens, carried in the same credential fields, so clients change only the secret. Tokens can optionally be minted from a CI OIDC token. Verification is enabled per project, then made mandatory. | P2 |
| FR-2.8 | **Personal identities for developer laptops (later).** | P2 |

### 7.3 Usage ledger

| ID | Requirement | Pri |
|---|---|---|
| FR-3.1 | Record every artifact fetch with: time, identity (org/project/build/person), package URL, version, filename, digest, ecosystem, cache hit/miss, decision applied, and client tool. | P0 |
| FR-3.2 | Record metadata requests as aggregates (identity × package × day), not individually. | P1 |
| FR-3.3 | Never lose ledger events because the control plane is unavailable. The data plane spools durably and replays. | P0 |
| FR-3.4 | Answer "which projects/builds used package X (optionally version range V), and when?" in under 2 s over the **entire retained history**, including archived periods, at target scale. | P0 |
| FR-3.5 | Accept declared SBOMs and lockfiles per build/project, and reconcile them against observed usage. | P1 |
| FR-3.6 | **Retention is an operator setting per data tier** (DESIGN §9.1): raw events (hot window), archive, and compact summaries. Raw events past the hot window are archived to object storage (Parquet), not lost. Archived periods stay exportable and can be rehydrated. By default, nothing is ever deleted: only moved to cheaper tiers. | P1 |

### 7.4 Policy

| ID | Requirement | Pri |
|---|---|---|
| FR-4.1 | Every package version has a **decision** in one of these states: `allowed`, `denied`, `pending`, `unknown`. Each decision records its reasons, evidence, the rules that produced it, and validity (`not_before`, `expires_at`). | P0 |
| FR-4.2 | **Real-time rules** are evaluated in the data plane at request time, without contacting the control plane. They use facts available then: package URL, version, publish time, license, known advisories, first-party flag and identity. | P0 |
| FR-4.3 | **Asynchronous requirements** are evaluated off the request path. Kinds: time (cooldown/age), external analysis (static analysis, malware scan), and human approval. While any is unmet, the version is `pending`. | P1 |
| FR-4.4 | Pending and denied versions are hidden from registry metadata where the engine supports it. Otherwise, artifact requests are refused with HTTP 403 and a human-readable reason that includes a decision or request ID. | P0 |
| FR-4.5 | Revocation: changing a decision to `denied` takes effect on cached artifacts within 60 s, without deleting them, so it is reversible. | P0 |
| FR-4.6 | Every rule has a mode: `enforce` or `monitor`. A monitor-mode rule records what it would have done and does not affect serving. | P0 |
| FR-4.7 | Waivers and exceptions are scoped (version, version range or package; org or project), carry a justification and an approver, and expire. | P1 |
| FR-4.8 | Approval workflow: developers request approval through the CLI, API or the 403 message's link. Approvers act through the CLI/API (P1) or web UI (P2). Notifications go out by webhook. | P1 |
| FR-4.9 | Policy is defined as code, versioned and reviewable. A policy change produces a diff of affected decisions (dry run) before it takes effect. | P1 |
| FR-4.10 | Re-evaluate decisions when policy changes, an advisory changes, an evaluator reports, or a waiver expires. | P1 |
| FR-4.11 | Pre-evaluate new upstream versions of packages already in the inventory, so async checks usually finish before a cooldown expires. | P2 |
| FR-4.12 | Project-scoped policy overrides, for example a stricter policy for production services. Requires verified identity (FR-2.7); otherwise a project could claim a laxer policy by naming another project. | P2 |

### 7.5 Vulnerability analysis

| ID | Requirement | Pri |
|---|---|---|
| FR-5.1 | Ingest OSV data, which includes GHSA, PyPA, Go and RustSec advisories and OpenSSF `MAL-` malicious-package reports. Ingest incrementally, and process modifications and withdrawals. | P0 |
| FR-5.2 | Match advisories to every package version in the ledger, using each ecosystem's version semantics. | P0 |
| FR-5.3 | Produce a vulnerability report for any project, build, package or the whole org, as text, JSON and CycloneDX VDR/VEX. | P0 |
| FR-5.4 | Continuously re-evaluate: a new or changed advisory updates findings within 1 hour and emits events for affected projects and builds. | P1 |
| FR-5.5 | Record VEX statements (not affected, fixed, and so on) per project or org, and apply them in reports. | P1 |
| FR-5.6 | Feed findings to policy. For example: deny `MAL-` matches, and require approval for critical CVEs. | P1 |

### 7.6 SBOM

| ID | Requirement | Pri |
|---|---|---|
| FR-6.1 | Export an SBOM (CycloneDX 1.6 JSON, SPDX 2.3 JSON) for any build, from observed usage, optionally merged with declared usage. | P1 |
| FR-6.2 | Export an SBOM for a project, either as the union over a time window or from its latest build on a given branch. | P1 |
| FR-6.3 | SBOM components carry Airlock annotations: decision state, first-party flag, digest, and fetch time. | P1 |

### 7.7 Third-party integration

| ID | Requirement | Pri |
|---|---|---|
| FR-7.1 | Push SBOMs to external analyzers. The first connector is OWASP Dependency-Track. | P1 |
| FR-7.2 | Ingest external findings (CycloneDX VEX/VDR, SARIF, and OSV-format JSON), attributed to their source. | P1 |
| FR-7.3 | Artifact scanners (ClamAV, Trivy, commercial products) can participate in admission through the engine's scanner HTTP contract, and their verdicts are recorded as decision evidence. | P1 |
| FR-7.4 | Emit outbound webhooks for decision changes, new findings, pending requests and approvals. | P1 |

### 7.8 First-party packages (Forgejo)

| ID | Requirement | Pri |
|---|---|---|
| FR-8.1 | Configured first-party namespaces (npm scope, PyPI name prefix, Go module path prefix, Cargo registry, RubyGems name or Bundler source) resolve only from the org's Forgejo package registry. | P1 |
| FR-8.2 | First-party versions carry provenance: source repository, commit, publisher and publish time, captured from Forgejo webhooks and its API. | P1 |
| FR-8.3 | First-party versions go through policy like any other package, with their own policy set (for example: no cooldown, provenance required). | P1 |
| FR-8.4 | Reports and SBOMs distinguish first-party from third-party components. | P1 |

### 7.9 Control plane: views and exports

| ID | Requirement | Pri |
|---|---|---|
| FR-9.1 | A CLI (`airlockctl`) gives text views of system status, projects, builds, packages, decisions, the pending queue and findings. | P0 |
| FR-9.2 | Every view is also available as JSON from the control-plane API. The CLI is a pure client of that API. | P0 |
| FR-9.3 | Export the ledger, decisions and findings as CSV and JSONL, filtered by time range and scope. | P1 |
| FR-9.4 | A read-only web dashboard shows overview, projects, packages, the pending queue and findings. | P2 |
| FR-9.5 | Approvals and waivers can be managed in the web UI. | P2 |
| FR-9.6 | Export in Parquet, or sync to a warehouse, for large-scale analysis. | P2 |

## 8. Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-1 **Latency** | Airlock's added latency on a cache-hit artifact request is ≤ 5 ms p99, excluding the engine. Metadata requests add ≤ 10 ms p99. |
| NFR-2 **Availability** | The data plane serves cached, allowed artifacts with the control plane down for at least 7 days. With the control plane down, new and unknown versions follow a configurable fail mode (closed by default in enforce mode). |
| NFR-3 **Scale (v1 target)** | 500 projects, 50k builds/month, 100k distinct package versions, 1k requests/s peak per data-plane node. Clean-cache CI re-fetches every dependency on every build, so artifact events scale as builds × dependencies: **roughly 15–75M/month (200M–900M/year)**. Compact summaries must stay small regardless (DESIGN §9.1). |
| NFR-4 **Durability** | Ledger events are durable at the data-plane node before the response completes. Loss is bounded only by the node's disk. |
| NFR-5 **Security** | v1 identities are asserted, not verified (§12, D6), so network access to the data plane must be restricted to CI networks. Once verified identity exists, credentials are stored only as hashes, and tokens carry their scope. Policy snapshots are signed by the control plane and verified by the data plane. Every decision, waiver, approval and policy change is audit-logged with its actor. The admin and approval APIs require authentication and role-based authorization. |
| NFR-6 **Operability** | Prometheus metrics, structured JSON logs and health/readiness endpoints on every component. Starts with a single `docker compose up`. |
| NFR-7 **Upgradability** | The control plane and data plane tolerate version skew of N-1 in both directions. Schema migrations are forward-only and can run online. |
| NFR-8 **Implementation** | All new code is Go. The engine runs as an unmodified or minimally patched upstream build. The code is written to be safely extended by AI coding agents: explicit standards, small packages and exhaustive tests. |

## 9. Success metrics

- 100% of CI package fetches are attributed to a project within 30 days of a project onboarding.
- "Who uses X@V?" is answered in under 1 minute end to end, measured from the advisory landing.
- Median time a pending version waits for an async decision is less than the cooldown window, so developers rarely see a pending refusal.
- Blocked fetches are explained: ≥ 95% of 403s are resolved without a support ticket. This is measured by approval requests self-served versus tickets.
- Builds that submit declared SBOMs reconcile with zero unexplained gaps between declared and observed usage.

## 10. Constraints and assumptions

- **Go only** for new code. Third-party binaries (the engine, Postgres, Forgejo, scanners) are used as-is.
- **Implemented by AI coding harnesses** (Claude Code or similar). This drives a preference for:
  - small, well-bounded components
  - specification-first interfaces (OpenAPI, JSON Schema)
  - deterministic tests
  - written standards (CODING_STANDARDS.md, ARCHITECTURE_STANDARDS.md)
- **The engine is GPL-3.0.** Airlock's own services talk to it over HTTP as a separate process, so Airlock's own code can be, and is, **MIT-licensed**. The git-pkgs libraries Airlock imports (`purl`, `vers`, `vulns`, `sbom`, `cooldown`, `registries`, `enrichment`, `forge`, `manifests`) are MIT.
- **The engine moves fast.** It received daily commits as of December 2026. Airlock pins a released engine version and upgrades deliberately.
- **Network egress control is external.** CI networks are restricted so that only Airlock reaches public registries. This is handled outside this project. Airlock assumes it and documents the required rules, but does not implement them.
- **Forgejo** is the first-party registry and CI system. Other forges are supported only through `git-pkgs/forge` abstractions, later.

## 11. Risks

| Risk | Mitigation |
|---|---|
| Engine changes break Airlock assumptions | Pin versions. Run a contract test suite against the engine in CI. Contribute extension points upstream rather than patching deeply. |
| Per-artifact attribution needs engine support (identity and PURL in its event output) | Upstream contribution (the engine's author has publicly offered to add this). In the interim, an edge-side path classifier covers the top ecosystems. |
| Pending-state semantics differ per ecosystem (metadata filtering exists for some ecosystems only) | Document a per-ecosystem support matrix. Fall back to 403 with reason. Contribute filtering upstream. |
| Client caches make observed usage incomplete | Declared SBOM reconciliation. Guidance on clean-cache CI. Report coverage gaps explicitly. |
| Developer friction leads to bypass (direct registry access) | Network egress policy outside Airlock. Monitor-first rollout. Fast, explained refusals. Self-service approvals. |
| Asserted identity can be spoofed: any client can claim any project, which falsifies the ledger | Restrict data-plane network access to CI. Record the source IP and flag identities seen from unexpected networks. Policy is org-wide in v1, so spoofing cannot gain access, only misattribute usage. Verified identity (FR-2.7) ships before per-project policy (FR-4.12). |
| Noisy advisory data causes outages through revocation | Confidence-aware rules. Monitor mode. Revocations are reversible and alerting. |

## 12. Decisions and remaining questions

### Decisions (2026-12-21)

| # | Question | Decision | Consequences |
|---|---|---|---|
| D1 | Org-wide or per-project policy? | **Org-wide first.** Per-project overrides are on the long-term roadmap. | FR-4.12 is P2 and depends on verified identity. |
| D2 | Developer laptops or CI only? | **CI only first.** | See "CI vs. laptops" below. FR-2.8 is P2. |
| D3 | Ecosystems? | **Day one: Go, Cargo, PyPI, RubyGems, npm.** Long term: everything the engine supports natively. | npm, PyPI and Cargo get pending and denied versions hidden from metadata. Go and RubyGems get a 403 with a reason until the engine filters their metadata (DESIGN §11, U6). |
| D4 | OS packages and container images? | **In scope eventually; deferred.** | DESIGN §15 lists the implications to resolve before scheduling. |
| D5 | Airlock licence? | **MIT.** | Never copy engine (GPL-3.0) code into Airlock. Integrate only over HTTP, config and logs. |
| D6 | Identity mechanism? | **Simplest first: asserted, unauthenticated identity**, accepting the spoofing risk. | No token issuance or CI secrets to start. Verified identity is a later milestone that reuses the same wire format. |
| D7 | When does Forgejo integration land? (decided 2026-12-23) | **M8, not M0.** Forgejo joins the stack with its first consumer, first-party packages. | M0 and M1 shipped without it. The M1 Forgejo Actions example needs only a runner, not a Forgejo instance in the stack. |

### CI vs. laptops: why the difference matters

| Concern | CI | Developer laptop |
|---|---|---|
| Identity | One project (and build) per job, set once in the pipeline template. | A person working across many projects. Needs a login flow and per-person credentials. |
| Ledger accuracy | Ephemeral runners with clean caches make observed usage close to complete. | Long-lived local caches hide most fetches, so observed usage is very partial. |
| Network control | CI egress can be forced through Airlock, closing the bypass. | Laptops move between networks and VPNs. Enforcement relies on client config, which users can change. |
| Friction | A blocked package fails a pipeline with a clear message. | A blocked package interrupts someone's work, so self-service approval becomes urgent. |
| Privacy | No personal data. | The ledger records what individuals fetched. That raises data-retention and privacy questions. |

### Remaining open questions

Resolved on 2026-12-21:

- **Retention is a configurable setting with tiered archiving** (FR-3.6). There is no fixed limit.
- **CI egress restriction** is handled outside this project (§10).

Still open:

1. Does Forgejo Actions in the target environment issue OIDC tokens? This only matters once verified identity is scheduled.
