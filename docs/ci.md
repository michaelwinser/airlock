# Configuring package clients: `airlockctl setup` and `airlockctl ci env`

Every package fetch must name its project, and in CI its build, as
`<project>[~<build>]` (DESIGN §5.1). The name goes in each client's usual
credential setting (DESIGN §5.2). `airlockctl` writes that configuration so
nobody has to.

Both commands need the edge's URL (`--url` or `AIRLOCK_URL`), which must be
HTTPS: Go sends credentials only over TLS.

## For a person: `airlockctl setup`

```
airlockctl setup npm --url https://airlock.example --project payments-api
airlockctl setup all --url https://airlock.example --project payments-api
```

Prints, for each ecosystem, what to add to a project or a workstation, with
notes on pitfalls (such as pip's `extra-index-url`). `-o json` gives the
same as data. It changes nothing.

## For a CI job: `airlockctl ci env`

```
airlockctl ci env >> "$GITHUB_ENV"                        # Forgejo or GitHub Actions
eval "$(airlockctl ci env -o sh --project p --build b)"   # any other shell
```

It writes a few files and prints environment variables that point the
clients at them, so later steps use Airlock without any configuration in the
repository. [deploy/examples/forgejo-actions/build.yaml](../deploy/examples/forgejo-actions/build.yaml)
is a complete workflow.

### Defaults

| Setting | Flag | Variable | Default in Forgejo/GitHub Actions |
|---|---|---|---|
| Edge URL | `--url` | `AIRLOCK_URL` | none: required |
| Project | `--project` | `AIRLOCK_PROJECT` | `$GITHUB_REPOSITORY`, lower-cased (`acme/payments-api`) |
| Build | `--build` | `AIRLOCK_BUILD` | `run-$GITHUB_RUN_ID` |
| Files | `--dir` | | `$RUNNER_TEMP/airlock`, else `airlock` in the temporary directory |
| Cargo home | `--cargo-home` | `CARGO_HOME` | `~/.cargo` |
| Extra CA | `--ca-file` | `AIRLOCK_CA_FILE` | none |
| Ecosystems | `--ecosystems` | | all: `npm,pypi,go,cargo,gem` |

A flag beats its variable, which beats the Actions default. `--anonymous`
configures the URLs without naming a project, for an edge that admits
anonymous requests during rollout (`identity.allow_anonymous`).

### What it sets

| Client | Variables | Files (owner-only, mode 0600) |
|---|---|---|
| npm | `NPM_CONFIG_USERCONFIG` | `npmrc`: `registry=` and the `_authToken` |
| pip, uv | `PIP_INDEX_URL`, `UV_DEFAULT_INDEX` (the identity in the URL's username) | |
| Go | `GOPROXY` (no `,direct`), `NETRC` | `netrc`: the edge's host:port and the identity |
| Cargo | `CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS=cargo:token`, `CARGO_REGISTRIES_AIRLOCK_TOKEN` | a marked block in `$CARGO_HOME/config.toml` (mode 0644, no secrets) |
| Bundler | `BUNDLE_USER_CONFIG` | `bundle-config`: a mirror of rubygems.org and its credentials |

With `--ca-file`: `NODE_EXTRA_CA_CERTS`, `PIP_CERT`, `SSL_CERT_FILE` (Go,
Ruby and pip) and `CARGO_HTTP_CAINFO`.

Output formats (`-o`): `dotenv` (default, `NAME=value` lines for
`$GITHUB_ENV`), `sh` (`export` lines for `eval`) and `json`. A line on
stderr says what was configured, as whom, and which files were written.

### Things to know

- **Cargo** reads source replacement only from config files, never from
  variables, so `ci env` merges a block between `# BEGIN airlock` and
  `# END airlock` into `$CARGO_HOME/config.toml`. Rerunning replaces the
  block. If that file already defines `[source.crates-io]`,
  `[source.airlock]` or `[registries.airlock]` outside the block, `ci env`
  stops rather than write a file Cargo would reject; leave out Cargo with
  `--ecosystems`, or configure it by hand (`airlockctl setup cargo`).
- **The variables replace user-level files** for the job: `~/.npmrc`
  (`NPM_CONFIG_USERCONFIG`), `~/.netrc` for Go (`NETRC`) and
  `~/.bundle/config` (`BUNDLE_USER_CONFIG`). `CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS`
  replaces Cargo's provider list. That is what an ephemeral CI job wants;
  on a workstation, prefer `airlockctl setup`.
- **Project-level settings still win:** a repository's own `.npmrc` that
  sets `registry=`, a `pip.conf` or `--index-url` in a requirements file, or
  a `.cargo/config.toml` that replaces crates.io elsewhere, overrides these.
- **Gemfiles keep `source "https://rubygems.org"`.** Bundler uses the
  mirror. The `gem` command itself is not configured.
- **`--ca-file` sets `SSL_CERT_FILE`,** which replaces the system's trusted
  roots for Go, Ruby and pip. Use it only where the clients talk to nothing
  but the edge, such as the development stack.
- **Stage 1 identities are not secrets** (DESIGN §5.1), so they appear in
  variables and job logs. When verified identity arrives (M10), the token
  goes in the same places, and the CI system's secret masking applies.

The e2e suite configures every client this way
([test/e2e/clients/airlock-env.sh](../test/e2e/clients/airlock-env.sh)),
reading the dotenv output as a runner reads `$GITHUB_ENV`.

## Build metadata and declared lockfiles (M5)

```
airlockctl ci begin                                  # after ci env: commit, branch, run URL, start
airlockctl ci end package-lock.json go.sum           # after the build: declare lockfiles, record the end
```

Both take the same `--url`, `--project`, `--build` and `--ca-file` as
`ci env`, with the same Actions defaults. `ci begin` sends the commit
(`--commit`, default `$GITHUB_SHA`), branch (`--branch`, default
`$GITHUB_REF_NAME`) and run URL (`--pipeline-url`, default the Actions
run's page). `ci end` uploads each file named and records when the build
finished; run it even when the build failed (`if: always()`). Either
fails, with the edge's reason, if the edge refuses; the build's package
fetches are not affected.

Underneath, they call two endpoints on the edge.

A CI job can tell Airlock about its build, on the edge it already uses,
with the same credentials as its package fetches (ADR-0016). The identity
must name a build, `<project>~<build>`, and its project passes the same
registration check as a fetch. The edge answers these itself; they never
reach the engine.

- `PUT /airlock/v1/build`, a JSON body with any of `commit`, `branch`,
  `pipeline_url` (http or https, no credentials), `started_at` and
  `finished_at` (RFC 3339). Fields left out keep what an earlier call set.
  At most 64 KiB.
- `PUT /airlock/v1/build/declared?file=<name>`, the file as the body, at
  most 10 MiB and 50,000 components. `name` says what the file is:
  `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`,
  `yarn.lock`, `go.sum`, `Cargo.lock`, `poetry.lock`, `uv.lock`,
  `Gemfile.lock`, a requirements file of exact `==` pins (`pip freeze`,
  `pip-compile`; other lines are skipped), or a CycloneDX or SPDX SBOM
  under any name. A manifest such as `package.json` is refused: it states
  constraints, not versions.

Both answer `202 Accepted`; the declared file's answer says how many
components it read and skipped, and its SHA-256. The edge ships what it
read to the control plane with its usage, so it arrives within seconds,
or after an outage once the control plane is back. A refusal is a 4xx
with a JSON `error` saying why. Components of ecosystems Airlock does not
serve (a Maven entry in an SBOM, say) are skipped and counted.

`airlockctl build show <project~build>` then shows the metadata and
reconciles the declared files against what the build fetched: versions
declared but not fetched through Airlock were served from a client cache
or fetched around Airlock; versions fetched but not declared are tooling
or a sign of an incomplete lockfile. For Go, `go.sum` also lists modules
whose packages the build never imports: Go downloads a module only when a
build needs one of its packages, so those show as declared but not
fetched. The build's SBOM (`airlockctl sbom build`) and vulnerability
report (`airlockctl vulns --build`) cover both.
