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
