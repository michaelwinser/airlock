# Airlock: Coding Standards

| | |
|---|---|
| Status | v0.1 |
| Applies to | All Go code, SQL, tests and tooling in this repository |
| Companion docs | [ARCHITECTURE_STANDARDS.md](ARCHITECTURE_STANDARDS.md) (structural rules), [../AGENTS.md](../AGENTS.md) (agent entry point) |

Rules have IDs (`CODE-ERR-1`). **MUST** rules are enforced by tooling where possible and by review otherwise. **SHOULD** rules may be broken with a reason stated in a comment or the PR. Where this document is silent, follow [Effective Go](https://go.dev/doc/effective_go), the [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments) and the [Google Go Style Guide](https://google.github.io/styleguide/go/), in that order.

---

## 1. Toolchain

| ID | Rule |
|---|---|
| CODE-TOOL-1 | Go version: the current stable release, pinned in `go.mod` with the `go` and `toolchain` directives (1.27.x at the time of writing). `GOTOOLCHAIN=auto` fetches it, so there is no need to match your local install. |
| CODE-TOOL-2 | Builds MUST use `CGO_ENABLED=0`, which keeps every binary pure Go and statically linked. A dependency that requires cgo is not allowed. |
| CODE-TOOL-3 | Formatting is `gofumpt` plus `goimports` (local prefix `github.com/michaelwinser/airlock`). |
| CODE-TOOL-4 | Linting is `golangci-lint` with the repository's `.golangci.yml`. That config enables at least: `errcheck`, `govet`, `staticcheck`, `revive`, `gosec`, `errorlint`, `wrapcheck` (on module boundaries), `contextcheck`, `noctx`, `bodyclose`, `sqlclosecheck`, `rowserrcheck`, `depguard` (forbidden imports), `forbidigo` (`time.Now`, `fmt.Print*`, `log.*`, `panic` outside the allowed places), `gocognit`, `misspell` and `unparam`. |
| CODE-TOOL-5 | `make check` runs everything CI runs: formatting check, lint, architecture test, `go vet`, unit tests with `-race`, a `make generate` diff check, `govulncheck`, and the licence check. **A change is not done until `make check` passes.** |
| CODE-TOOL-6 | Lint suppressions are written `//nolint:<linter> // <reason>`, naming exactly one linter and giving a reason. A bare `//nolint` is rejected. |

## 2. Packages and naming

| ID | Rule |
|---|---|
| CODE-PKG-1 | Package names are short, lowercase and singular nouns (`snapshot`, `classify`, `spool`). Do not use `util`, `common`, `helpers`, `misc`, `base` or `types`. |
| CODE-PKG-2 | Every package has a `doc.go` stating its purpose, its invariants, and (for packages that call out) each dependency's timeout and failure behaviour (ARCH-FAIL-1). |
| CODE-PKG-3 | Names do not stutter: write `snapshot.Store`, not `snapshot.SnapshotStore`. Use well-known initialisms consistently: `ID`, `URL`, `HTTP`, `PURL`, `SBOM`, `OSV`, `CEL`. |
| CODE-PKG-4 | No package-level mutable state. Package-level variables are only `const`-like values such as sentinel errors, compiled regexps and lookup tables. |
| CODE-PKG-5 | Constructors take explicit dependencies: `func New(db *pgxpool.Pool, clk clock.Clock, log *slog.Logger, ...) *Service`. Use an options struct beyond about four parameters. No `init()` functions with side effects. |
| CODE-PKG-6 | Interfaces are defined by the **consumer**, kept small, and named for behaviour (`DecisionSource`, `EventSink`). Functions accept interfaces and return concrete types. A module's `Service` interface (ARCH-MOD-1) is the deliberate exception. |
| CODE-PKG-7 | A file SHOULD stay under about 500 lines and a function under about 60 lines, with a cognitive complexity of 20 or less (`gocognit`). Split by responsibility, not arbitrarily. |

## 3. Errors

| ID | Rule |
|---|---|
| CODE-ERR-1 | Every error is handled or returned. Never use `_ = f()` on an error without a comment explaining why. |
| CODE-ERR-2 | Wrap errors with context using `%w`: `fmt.Errorf("load snapshot %s: %w", path, err)`. Messages are lowercase, have no trailing punctuation, and do not start with "failed to" or "error". |
| CODE-ERR-3 | Expected conditions use exported sentinel errors (`var ErrNotFound = errors.New("decision not found")`) or typed errors. Callers check them with `errors.Is` or `errors.As`, never by comparing strings. |
| CODE-ERR-4 | HTTP status codes and problem types are derived from errors in **one place** per server (the `api` module's error mapper, or the gateway's refusal writer). Handlers do not choose status codes ad hoc. |
| CODE-ERR-5 | `panic` is reserved for programmer errors that cannot be handled, such as an impossible switch case or an invariant violated during wiring. Never panic on input, I/O or configuration. Servers recover from panics in middleware, log them, and return a 500. |
| CODE-ERR-6 | Do not log and then return the same error. Do one or the other. Log where the error is finally handled. |

## 4. Context, concurrency and time

| ID | Rule |
|---|---|
| CODE-CTX-1 | `context.Context` is the first parameter of any function that does I/O or may block. Never store it in a struct. Never pass `nil`. Use `context.Background()` only in `main` and in tests. |
| CODE-CTX-2 | Every outbound call has a deadline, taken from the context or from an explicit `context.WithTimeout`. HTTP clients are never `http.DefaultClient`. They are constructed with timeouts. |
| CODE-CONC-1 | Every goroutine has an owner that waits for it (`errgroup.Group`, or a `sync.WaitGroup` with a shutdown path). There are no fire-and-forget goroutines. |
| CODE-CONC-2 | Shared state is protected by a mutex placed next to the fields it guards, with a comment naming them. Prefer confining state to a single goroutine over sharing it. |
| CODE-CONC-3 | Tests run with `-race`. A data race is a bug of the highest priority. |
| CODE-TIME-1 | Use the injected `clock.Clock` (ARCH-TIME-1). Durations are `time.Duration`. Configuration durations accept the `d` suffix (`7d`) through the shared `config.Duration` type. |
| CODE-TIME-2 | IDs are generated through an injected `id.Generator` (ULID), so tests are deterministic. |

## 5. Logging, metrics and secrets

| ID | Rule |
|---|---|
| CODE-LOG-1 | Use `log/slog` with the JSON handler. The logger is injected through constructors, never `slog.Default()` in library code. Do not use `fmt.Print*` or `log.*` outside `cmd/` usage output. |
| CODE-LOG-2 | Log messages are constant lowercase strings, and variables go in attributes: `log.InfoContext(ctx, "snapshot applied", "revision", rev)`. |
| CODE-LOG-3 | Use the standard attribute keys: `request_id`, `job_id`, `edge_id`, `principal`, `project`, `build`, `ecosystem`, `purl`, `decision_id`, `revision`, `err`. Add new keys to `internal/shared/obs/keys.go`. Do not invent synonyms. |
| CODE-LOG-4 | Levels: `DEBUG` is for developer detail; `INFO` is for state changes such as a snapshot applied or a job completed; `WARN` is for degraded operation, including any fail-open path; `ERROR` is for a failure needing operator attention. The per-request success path logs nothing above `DEBUG`. The edge request log and the ledger record those requests. |
| CODE-SEC-1 | Secrets (tokens, keys, passwords, URL userinfo) are held in `secret.String`, whose `LogValue` and `String` both return `[REDACTED]`. URLs are logged through `obs.RedactURL`. A secret appearing in a log or error message is a security bug. |
| CODE-SEC-2 | Compare secrets with `crypto/subtle.ConstantTimeCompare`. Use only `crypto/*` from the standard library and `golang.org/x/crypto`. Never write your own cryptography. |
| CODE-MET-1 | Metrics are named `airlock_<binary>_<subsystem>_<name>_<unit>` (for example `airlock_edge_gateway_requests_total` or `airlock_cp_jobs_duration_seconds`), and label values follow ARCH-OBS-2. Register metrics on an injected `prometheus.Registerer`, never the global default. |

## 6. HTTP

| ID | Rule |
|---|---|
| CODE-HTTP-1 | Servers use the standard library `net/http` with `http.ServeMux` method and path patterns. API servers use oapi-codegen's strict server interface over it. Every `http.Server` sets `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout` (except streaming artifact paths, which use per-request deadlines), `IdleTimeout` and `MaxHeaderBytes`. |
| CODE-HTTP-2 | Request bodies are wrapped in `http.MaxBytesReader`. Response bodies are always closed (`bodyclose`). |
| CODE-HTTP-3 | Public API JSON decoding uses `DisallowUnknownFields`. Inter-plane decoding does not (ARCH-API-5). |
| CODE-HTTP-4 | The edge's reverse proxy streams. It MUST NOT buffer artifact bodies in memory. Response rewriting, such as Cargo's `config.json`, is limited to small, bounded metadata documents with an explicit size cap. |

## 7. Database

| ID | Rule |
|---|---|
| CODE-DB-1 | Use PostgreSQL through `pgx/v5` (`pgxpool`). Queries are written in SQL and compiled to Go with `sqlc`, in one `query` package per module (for example `internal/cp/identity/store/query`: the `.sql` files, `sqlc.yaml`, and the generated `*.gen.go`). Each `sqlc.yaml` lists only its module's migrations as the schema, so a query cannot name another module's tables (ARCH-MOD-3). No ORM. Use hand-written dynamic SQL only for filter builders, and parameterize it always. Never build SQL by string concatenation. |
| CODE-DB-2 | Migrations use `pressly/goose` with embedded SQL files, named `migrations/NNNN_<module>_<description>.sql` with both up and down sections. The down section is for local development only. Production is forward-only (ARCH-DATA-2). |
| CODE-DB-3 | Never use `SELECT *`. Name the columns. Every query takes a context. Transactions are short. No network calls happen while a transaction is open. |
| CODE-DB-4 | Bulk ingest, such as ledger events, uses `COPY` or batched `INSERT ... ON CONFLICT DO NOTHING` keyed on the event ID. |
| CODE-DB-5 | A new query against a large table (`usage_events` or `findings`) ships with an `EXPLAIN` note in the PR description showing that it uses an index or partition pruning. |

## 8. Configuration and CLI

| ID | Rule |
|---|---|
| CODE-CFG-1 | Configuration is a typed struct with `yaml` tags, defaults set in one `Default()` function, and a `Validate() error` that reports **all** problems at once. Environment overrides use the `AIRLOCK_` prefix plus the upper-snake-case key path. |
| CODE-CLI-1 | `airlockctl` uses Cobra. Every command supports `--output table|json` (plus `csv` for lists). Table output goes to stdout, diagnostics to stderr. Exit code 0 means success, 1 means an error, and 2 means a usage error. |
| CODE-CLI-2 | CLI JSON output is the API's JSON, unmodified. Scripts can rely on it as much as they can rely on the API. |

## 9. Testing

| ID | Rule |
|---|---|
| CODE-TEST-1 | Tests use the standard `testing` package plus `github.com/google/go-cmp/cmp` for comparisons. There are no assertion frameworks and no mocking frameworks. Fakes are hand-written, small and live next to the interface they implement (`fake.go` in a `xtest` sub-package). |
| CODE-TEST-2 | Tests are table-driven where there are several cases. Subtests are named with `t.Run(tc.name, ...)`. Use `t.Parallel()` unless the test shares state. |
| CODE-TEST-3 | **No sleeps.** Wait on conditions using the fake clock, channels, or a bounded `eventually(t, cond)` helper with a short poll and a hard timeout. |
| CODE-TEST-4 | Golden files live in `testdata/` and are refreshed with `go test ./... -update`. Golden diffs are reviewed like code. |
| CODE-TEST-5 | Integration tests (real PostgreSQL, the engine container) carry the `//go:build integration` tag and run in `make test-integration` and in CI. Unit tests MUST NOT need Docker. |
| CODE-TEST-6 | Every parser of external input has a `Fuzz*` test with a seed corpus in `testdata/fuzz/` (ARCH-SEC-5). |
| CODE-TEST-7 | Every bug fix includes a test that fails without the fix. |
| CODE-TEST-8 | Coverage: domain packages (`policy`, `classify`, `identity`, `snapshot`, `vuln` matching, `sbom`) SHOULD stay at or above 80% line coverage. Coverage is a floor, not a goal. Test behaviour, not implementation details. |
| CODE-TEST-9 | **Never weaken a test to make it pass.** Do not delete cases, loosen assertions or add skips without a linked issue and a stated reason. |

## 10. Dependencies

| ID | Rule |
|---|---|
| CODE-DEP-1 | Prefer, in order: the standard library; `golang.org/x/*`; the git-pkgs MIT libraries (`purl`, `vers`, `vulns`, `sbom`, `manifests`, `registries`, `enrichment`, `forge`, `cooldown`, `spdx`); then the approved list below. |
| CODE-DEP-2 | **Approved list:** `jackc/pgx/v5`, `pressly/goose/v3`, `sqlc` (tool only), `google/cel-go` (module path `cel.dev/cel-go` since v0.26), `spf13/cobra`, `prometheus/client_golang`, `oapi-codegen/runtime` and `oapi-codegen` (tool), `oklog/ulid/v2`, `google/go-cmp`, `testcontainers/testcontainers-go` (tests only), `gopkg.in/yaml.v3` or `sigs.k8s.io/yaml`. |
| CODE-DEP-3 | Adding anything else requires a PR note covering why the standard library or the approved list is not enough, its licence, maintenance activity, and its transitive dependency count. **Allowed licences:** MIT, BSD-2/3-Clause, Apache-2.0, ISC, MPL-2.0 (unmodified). GPL, AGPL, LGPL, SSPL and unlicensed code are forbidden (Airlock is MIT; ARCH-ENG-2). A licence check runs in `make check`. |
| CODE-DEP-4 | Keep `go.mod` tidy. `govulncheck` MUST be clean, or each finding must carry a documented, dated exception in `docs/security-exceptions.md`. |

## 11. Generated code and comments

| ID | Rule |
|---|---|
| CODE-GEN-1 | Generated files end in `.gen.go`, carry the standard `// Code generated ... DO NOT EDIT.` header, and are produced only by `make generate`. Never hand-edit them. |
| CODE-DOC-1 | Every exported identifier has a doc comment starting with its name. Comments explain **why** and the invariants. They do not narrate what the code plainly does. |
| CODE-DOC-2 | Ecosystem quirks (normalization rules, protocol oddities) are commented at the point of handling, with a link to the ecosystem's specification or the engine documentation. |
| CODE-DOC-3 | `TODO`s include an issue reference: `// TODO(#123): ...`. |

## 12. Commits and pull requests

| ID | Rule |
|---|---|
| CODE-GIT-1 | Commit subjects follow `<area>: <imperative summary>`, at most 72 characters (for example `edge/classify: add RubyGems artifact paths` or `docs: add coding standards`). The body explains why. |
| CODE-GIT-2 | One issue per PR. A PR SHOULD be at most about 500 changed lines, excluding generated code and golden files. Mechanical changes (renames, regeneration) go in separate commits from behavioural changes. |
| CODE-GIT-3 | The PR description has four parts: **What**, **Why** (issue or roadmap link), **How tested** (commands run, new tests, e2e scenarios touched), and **Docs** (which docs changed, or why none needed to). |
| CODE-GIT-4 | Never force-push to `main`. Work on branches named `<area>/<short-topic>`. `main` is always green (ROADMAP operating rule 1). |
