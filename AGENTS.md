# AGENTS.md: guide for coding agents working on Airlock

Airlock is a policy-governed package repository for a development organization. It is built around the [git-pkgs proxy](https://github.com/git-pkgs/proxy) (the "engine"). Airlock adds:

- identity on every fetch
- a ledger of every package version each project and build used
- org-wide policy, evaluated in real time or asynchronously
- continuous vulnerability analysis
- SBOMs
- integrations with scanners and with Forgejo

All new code is Go. Airlock is MIT-licensed. The engine is GPL-3.0 and is used only as a separate process.

## Current state

**M0, M1 (edge gateway with asserted identity), M2 (control plane and usage ledger, accepted 2026-12-23) M3 (native vulnerability reporting, accepted 2026-12-24) M4 (policy v1, accepted 2026-12-24), M5 (builds and SBOMs, accepted 2026-12-24), M6 (policy v2: approvals, waivers and pre-evaluation, accepted 2026-12-24) and M7 (third-party integrations, accepted 2026-12-24) are done and accepted. M8 (first-party packages via Forgejo) is on hold pending a conversation with the engine's maintainer (issue #78). M9a (exports, ledger archive, reports, `airlockctl top`; ADR-0019) is accepted (2026-12-25); M9b (web UI with local accounts and roles; ADR-0020) is accepted (2026-12-25). Next is a field trial on real projects (packaging, dogfooding, real-world clones), being planned with the owner; further milestones wait for it.** See [docs/ROADMAP.md](docs/ROADMAP.md). Everything in "Commands" works. The stack runs the engine behind `airlock-edge` (`https://localhost:8443`, development CA in `deploy/compose/.certs/`) and `airlock-cp` (`https://localhost:8444`, API in [docs/api.md](docs/api.md); `airlockctl status`, `project`, `edge`, `package users`, `usage`, `build`, `anomaly`, `settings`, `vulns`, `advisory`, `policy` (`apply`, `list`, `get`, `diff`, `delete`, `dry-run`), `decision show`, `why`, `sbom build|project`, `ci env|begin|end`, and from M6 `pending`, `approve`, `deny`, `request`, `waiver add|list|revoke`). The edge ships usage events to the control plane (`internal/edge/shipper`) and decides from a signed snapshot it pulls from it (`internal/edge/snapsync`). The control plane syncs OSV advisories, matches them to catalog versions as findings (`internal/cp/vuln`), runs that work on a Postgres job queue (`internal/cp/jobs`) and sends finding webhooks (`internal/cp/connectors/webhook`, docs/webhooks.md). Policies (`internal/cp/policy`, DESIGN §7.4) decide every catalog version; the edge renders the decisions into the engine's denylist and cooldown (`internal/edge/engineconf`) and decides cache misses at admission (`internal/edge/admission`). CI jobs report build metadata and declare lockfiles to the edge (`internal/edge/builds`, ADR-0016); the control plane reconciles them with what each build fetched (`airlockctl build show`) and exports build SBOMs (`internal/cp/sbom`). M6 adds pending decisions, approval requests and expiring waivers (`internal/cp/policy/store`, DESIGN §7.5, ADR-0017), and release data: the `catalog.releases` job reads publish times and new releases from the registries (`internal/cp/catalog/upstream`) so policy decides new releases before any build asks. M7 adds signed webhook endpoints with event filters (`webhooks.endpoints`, Standard Webhooks, `internal/cp/connectors/webhook`), external findings (`POST /v1/findings:ingest`, `airlockctl findings ingest`, `internal/cp/vuln/external`), VEX statements (`airlockctl vex`), the Dependency-Track connector (`internal/cp/connectors/dtrack`, `airlockctl dtrack sync`), artifact scanners at admission with verdicts as evidence (`admission.scanners`, `internal/edge/admission`), the `scan` requirement with edge rescans, and the ClamAV adapter (`cmd/airlock-clamav`, `make up CLAMAV=1`). M9a adds exports to storage (`airlockctl export`, `internal/cp/reports`, `internal/cp/blobstore`), the report catalog (`airlockctl report`), `airlockctl top`, and the Parquet ledger archive with rehydration (`airlockctl ledger retention|archive|rehydrate`, `internal/cp/ledger/archive`, docs/archive.md). M9b adds people: local accounts in a users file (`auth.users_file`, `internal/cp/identity/accounts`, `airlockctl auth hash-password`), sessions (`POST /v1/sessions`, `GET /v1/me`), a role per operation (`internal/cp/api/roles.go`, docs/api.md), and the web UI at `https://localhost:8444/ui/` (`internal/cp/web`, an in-process client of `/v1`, no JavaScript). The dev stack's accounts are in `deploy/compose/users.yaml`, each with the password `<name>-dev-password`.

## Read before you change anything

| If you are… | Read |
|---|---|
| Doing anything | This file, then [docs/ARCHITECTURE_STANDARDS.md](docs/ARCHITECTURE_STANDARDS.md) and [docs/CODING_STANDARDS.md](docs/CODING_STANDARDS.md) |
| Implementing a roadmap item | Its milestone in [docs/ROADMAP.md](docs/ROADMAP.md), and the DESIGN sections it references |
| Touching identity, policy, the ledger or the engine | [docs/DESIGN.md](docs/DESIGN.md) §5, §7, §9 and §11 respectively |
| Touching the request path (gateway, admission, engine config) | [docs/request-lifecycle.md](docs/request-lifecycle.md) |
| Asking "why do we need this?" | [docs/PRD.md](docs/PRD.md). Requirement IDs look like `FR-3.4`. |

Standards rules have IDs (`ARCH-PLANE-1`, `CODE-ERR-2`). Cite them in commit messages, PR descriptions and review comments.

## Commands

```
make up                # start the dev stack (control plane, edge, engine, postgres, fixture registry; UPSTREAM=public for real registries)
make down              # stop it, keeping volumes; `make reset` also deletes them
make requests          # follow the edge's request log
make webhooks          # what the fixtures stack's webhook receiver got (docs/webhooks.md)
make check             # everything CI runs: fmt, lint, archtest, vet, unit tests (-race), generate-diff, govulncheck, licences
make test              # unit tests only
make test-integration  # tests tagged `integration`, against a throwaway PostgreSQL (needs Docker)
make e2e               # end-to-end scenarios against `make up`
make compat            # the previous milestone's e2e suite with either plane upgraded (N-1, ARCH-TEST-5; test/compat/PREVIOUS)
make bench             # cache-hit latency the edge adds (M1 budget: p99 under 5 ms)
make demo M=0          # milestone acceptance demo (starts its own clean stack)
make generate          # regenerate code from api/ and sqlc queries
make build             # binaries into bin/; e.g. bin/airlockctl setup all --url https://localhost:8443 --project p (docs/ci.md)
```

## How to work

1. **Pick one issue or roadmap item.** Stay inside its scope. If you discover needed work outside it, note it in the PR and do not do it.
2. **Find the relevant rules** in the standards docs, and the relevant DESIGN section.
3. **Interfaces first.** If the change touches the API, snapshot or events, edit `api/` first, then run `make generate`.
4. **Write the test first** where practical: a unit test for logic, and an e2e scenario for anything in a milestone's exit criteria.
5. **Implement** in the smallest change that passes. Aim for about 500 changed lines or fewer.
6. **Run `make check`** (and `make e2e` if behaviour visible to clients changed). Fix everything. Never weaken a test to pass (CODE-TEST-9).
7. **Update docs in the same change:**
   - DESIGN.md where reality diverged
   - `docs/configuration.md` for new config keys
   - `docs/ecosystems.md` for ecosystem behaviour
   - `docs/engine.md` for engine workarounds
   - a new ADR if required (ARCH-ADR-1)

## Definition of done

- [ ] `make check` passes. If e2e-relevant, `make e2e` passes.
- [ ] If the change adds or alters milestone behaviour, the milestone's demo (`demo/mN.sh`) shows it and passes, and every earlier demo still passes (ARCH-TEST-6). The owner accepts milestones by watching the demo, so it must tell the truth: check what it claims, never just print it.
- [ ] New behaviour has tests. Parsers of external input have fuzz tests. Bug fixes have regression tests.
- [ ] Docs are updated (see step 7). The PR description has What / Why / How tested / Docs (CODE-GIT-3).
- [ ] No new dependency outside the approved list without a justification note (CODE-DEP-3).
- [ ] Messages shown to package clients explain the reason and the next step (ARCH-API-9).

## Stop and ask a human before

- Editing a migration that has already been merged (ARCH-DATA-2). Write a new migration instead.
- Changing a released snapshot or event schema, or the public API, in a way that is not additive (ARCH-API-3, ARCH-API-4).
- Changing the engine pin, or adding engine patches (ARCH-ENG-4, ARCH-ENG-7).
- Adding a datastore, broker, external service, module or binary (ARCH-ADR-1).
- Making anything fail open, or turning a monitor-mode rule to enforce by default (ARCH-FAIL-2, ARCH-POL-3).
- Deleting data outside the archive sweep, or changing retention defaults (ARCH-DATA-9).
- Anything that would copy or import engine (GPL) code (ARCH-ENG-2).
- Resolving a conflict between DESIGN.md and the standards. Raise it; do not choose silently.

## Never

- Call the control plane synchronously from the data plane request path (ARCH-PLANE-1).
- Put package URLs, identities or IPs in metric labels (ARCH-OBS-2).
- Log secrets or URL userinfo (CODE-SEC-1).
- Call `time.Now()` in domain logic (ARCH-TIME-1).
- Depend on public registries in PR CI. Use `test/fixtureregistry` (ARCH-TEST-2).
- Hand-edit `*.gen.go` files (CODE-GEN-1).

## Repository map

```
cmd/{airlock-cp,airlock-edge,airlockctl}/   wiring only
internal/cp/<module>/                        control plane: api identity ledger catalog policy vuln sbom connectors jobs reports
internal/edge/<subsystem>/                   data plane: gateway classify admission snapsync shipper spool
internal/ctl/                                airlockctl
internal/shared/                             code shared across binaries (no imports of cp/edge/ctl)
api/                                         openapi.yaml (source of truth) + the generated Go package
migrations/                                  SQL, forward-only
test/e2e/, test/fixtureregistry/             end-to-end scenarios and fixture registries
third_party/engine/                          engine pin, contract tests
deploy/                                      compose, k8s, examples
docs/                                        PRD, DESIGN, ROADMAP, standards, adr/, engine.md, ecosystems.md
```
