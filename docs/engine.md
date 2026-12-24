# The engine (git-pkgs/proxy)

Airlock's data plane serves packages through [git-pkgs/proxy](https://github.com/git-pkgs/proxy), called "the engine" throughout the docs. This file records which engine version Airlock runs, which features it relies on, and every workaround for a missing engine feature. The rules are in [ARCHITECTURE_STANDARDS.md §2](ARCHITECTURE_STANDARDS.md#2-the-engine-boundary).

## Pinned version

| Version | Image | Pinned on | Reason |
|---|---|---|---|
| v0.13.0 | `ghcr.io/git-pkgs/proxy@sha256:a393a0e8c66c02c1ba012078d6b02cacef168478ac4806e2a585827550dd4ca9` | 2026-12-21 | Initial pin (M0) |

The pin lives in [`third_party/engine/VERSION`](../third_party/engine/VERSION). To change it:

1. Update `VERSION` with the new tag and its image digest (`docker inspect --format '{{index .RepoDigests 0}}' ghcr.io/git-pkgs/proxy:<version>`).
2. Read the engine's release notes for changes to the features listed below.
3. Run the contract suite and the e2e suite.
4. Add a row to the table above.

## Features Airlock relies on

| Feature | Engine docs | Used for | Since |
|---|---|---|---|
| Ecosystem handlers for npm, PyPI, Go, Cargo and RubyGems | README "Configuring Package Managers" | Serving and caching the day-one ecosystems | M0 |
| `upstream.*` URLs and `upstream.allow_private_hosts` | configuration.md "Upstream Registries" | Pointing the engine at `test/fixtureregistry` in CI | M0 |
| `/stats` | README "Stats Response" | e2e checks that a second install is served from cache | M0 |
| `base_url` rewriting of artifact URLs | architecture.md "Request Flow" | Clients keep sending credentials to the same host (ADR-0011). `base_url` is set to the **edge's** public URL, so every download link leads back through the edge; verified for all five day-one clients (docs/ecosystems.md) | M1 |
| JSONL access log | configuration.md "Access Log" | Cache hit or miss per usage event: a request whose `request_id` has `event: "upstream"` records before its `event: "request"` record was a miss (`internal/edge/shipper`) | M2 |
| Denylist entries with a `reason`, cooldown `ecosystems` | configuration.md "Version denylist", "Cooldown" | Enforcing decisions and age rules: the edge renders them from the snapshot (`internal/edge/engineconf`). The reason (rule, advisory, decision ID, `airlockctl why`) is in the engine's 403: "package version blocked by denylist: <purl> (reason: …)". npm, PyPI and Cargo metadata leave denied versions out; Go and RubyGems list them and refuse the download (U6). An npm tarball in cooldown answers 404 "version not found"; a cached PyPI file is still served by its URL (U7) | M4 |
| `-config`, `--control-socket`, `proxy config test`, `proxy reload`, `proxy status` | configuration.md "Configuration" (control socket) | Applying the rendered file without a restart and knowing whether it was accepted (ADR-0015). `reload` exits non-zero, printing "configuration rejected, current settings unchanged: …", if the server refuses the file; `status` prints "Denylist entries: N", which the edge compares | M4 |
| Scanner HTTP contract, `scanning.*` | configuration.md "Artifact Scanning" | Admission on every cache miss (`internal/edge/admission`): block mode, `fail_open: false`, the edge's bearer token in `headers`. A refusal reaches the client as 403 "artifact blocked by security scan: <reason>", and nothing is cached, so the next request is decided again. `scanning.*` is read only at start | M4 |
| Private routes, named repositories | configuration.md "Private package routes", "Named repositories" | First-party packages (M8) | M8 |

## Upstream contributions and workarounds

Each gap is tracked as an upstream contribution (DESIGN §11). While a gap is open, the Airlock-side workaround is listed here with the package that holds it (ARCH-ENG-6).

| ID | Upstream change | Status | Workaround in Airlock |
|---|---|---|---|
| U1 | Trusted principal header, package URL, hit/miss and hash in access-log records | Not yet opened upstream; drafted and tracked in #25 (to discuss with the maintainer first) | `internal/edge/classify`: per-ecosystem classifiers derive the package URL, version and file name from the request path |
| U2 | Accept inbound request ID from a trusted hop | Not yet opened upstream; drafted and tracked in #24. v0.13.0 already logs an inbound `X-Request-Id` as its `request_id`, undocumented; the upstream change would make that a contract | `internal/edge/gateway` sends its request ID as `X-Request-Id` (replacing any client value); `internal/edge/shipper` joins the access log on it. `test/e2e` `TestUsageIsShipped` and the cache states in the ledger depend on it |
| U3 | Dynamic denylist source; optional allowlist mode | Not yet opened | `internal/edge/engineconf` renders the whole denylist into the engine's file and reloads it over the control socket on every snapshot that changes it (ADR-0015). The edge image carries the engine's unmodified `proxy` CLI for this (third_party/engine/NOTICE) |
| U4 | Structured event output | Not yet opened (planned M4) | — |
| U5 | More private-route ecosystems; Cargo `auth-required` option | Not yet opened | — |
| U6 | Denylist metadata filtering for Go and RubyGems | Not yet opened | None needed for safety: the download is refused with 403 and the reason. Go and RubyGems clients still see the version listed, so they pick it and fail rather than resolving to the previous one (docs/ecosystems.md) |
| U7 | Cooldown refuses a cached PyPI file requested by its URL | Not yet opened upstream; tracked in #48 (to discuss with the maintainer first) | None yet. The simple index leaves the version out, so resolvers pick an older one; a lockfile or a direct URL naming a cached file still gets it. The other four ecosystems refuse the download (docs/ecosystems.md). A deny decision is not affected: it refuses the file |
| — | Per-client path prefix (`X-Forwarded-Prefix`), git-pkgs/proxy#1027 | Filed 2026-12-22. The maintainer recommends a static absolute `base_url` with credentials as Basic auth, which is Airlock's design; reply and close, tracked in #26 | Not needed: identity travels in credentials, never in the URL |

## Patches

None. Airlock runs the upstream image unmodified.
