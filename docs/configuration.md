# Configuration

Every Airlock configuration key (ARCH-CFG-3). Each binary reads one YAML
file (`-config`), then `AIRLOCK_*` environment variables, which win
(ARCH-CFG-1). The variable for a key is `AIRLOCK_` plus its path in upper
snake case: `identity.allow_anonymous` is `AIRLOCK_IDENTITY_ALLOW_ANONYMOUS`.
Unknown keys and invalid values stop the binary at startup, with every
problem listed.

Durations take Go syntax (`90s`, `2m`, `1h30m`) or whole days (`7d`).

## airlock-edge

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:8443` | Address package clients connect to. |
| `admin_listen` | `127.0.0.1:9090` | Address for `/healthz`, `/readyz` (the engine answers its health check) and `/metrics`. Keep it off the network clients use. |
| `tls.cert_file` | none | PEM certificate served on `listen`. Required unless `tls.disabled`. |
| `tls.key_file` | none | Its private key. |
| `tls.disabled` | `false` | Serve plain HTTP on `listen`, for an edge behind a TLS-terminating proxy. Clients still need HTTPS end to end: Go sends credentials over nothing else. |
| `engine.url` | `http://127.0.0.1:8080` | The engine's internal address. No path. |
| `engine.response_header_timeout` | `2m` | How long to wait for the engine to start answering. A cache miss includes the engine's upstream fetch, so keep it generous. Bodies then stream without a deadline. |
| `engine.dial_timeout` | `5s` | Connection timeout to the engine. |
| `identity.allow_anonymous` | `false` | Admit requests that name no project, recorded as anonymous. A rollout switch only; it is logged at `WARN` on startup. Requests with an invalid identity are refused regardless. |
| `request_log.path` | `-` | File the request log is appended to, one JSON object per request; `-` is standard output. Application logs always go to standard error. |
| `help_url` | the repository's `docs/ecosystems.md` | Link included in every refusal a client sees. |

The engine's `base_url` must be the edge's public URL, so that the download
links it writes into metadata send clients back through the edge
(docs/engine.md).

### Request log record

| Field | Meaning |
|---|---|
| `time` | When the request arrived (UTC). |
| `request_id` | ULID, also returned to the client as `X-Airlock-Request` and passed to the engine. |
| `project`, `build` | The identity the client named; absent when it named none. |
| `anonymous` | `true` when admitted by `identity.allow_anonymous`. |
| `ecosystem` | `npm`, `pypi`, `golang`, `cargo` or `gem`; absent for paths outside them. |
| `method`, `path` | The request. |
| `kind` | What the path fetched: `artifact` (a package file), `metadata` (about a package or version) or `other`; absent for paths outside the ecosystems. |
| `purl`, `version` | The package URL without a version (`pkg:npm/%40types/node`, normalized for its ecosystem) and the version; absent when the path names no package or version. Always present for artifacts. |
| `filename` | The artifact's file name, which tells a version's variants apart (a gem's platform, a wheel's tags). |
| `status`, `bytes` | The response status and body size; status 499 when the client went away first. |
| `duration_ms` | Time to the end of the response body. |
| `outcome` | `forwarded`, `no_identity`, `invalid_identity`, `not_found`, `method_not_allowed`, `upstream_error` or `client_closed`. |
| `source_ip`, `user_agent` | The connection's peer and the client's `User-Agent`. Forwarded headers are not trusted in v1. |

### Metrics

On `admin_listen`, labels from closed sets only (ARCH-OBS-2):

- `airlock_edge_gateway_requests_total{ecosystem, outcome}`
- `airlock_edge_gateway_request_duration_seconds{ecosystem}`
- `airlock_edge_gateway_request_log_errors_total`
- the Go runtime and process collectors.

## airlockctl

`airlockctl setup` and `airlockctl ci env` read `AIRLOCK_URL`,
`AIRLOCK_PROJECT`, `AIRLOCK_BUILD` and `AIRLOCK_CA_FILE` when the matching
flag is absent; [ci.md](ci.md) lists every flag and default.

## Development stack

`deploy/compose/` reads these from the environment when you run `make up`:

| Variable | Default | Meaning |
|---|---|---|
| `UPSTREAM` | `fixtures` | `fixtures` (test/fixtureregistry) or `public` (the real registries). A make variable. |
| `AIRLOCK_PORT` | `8443` | The edge, on host loopback: `https://localhost:$AIRLOCK_PORT`. |
| `AIRLOCK_ADMIN_PORT` | `9090` | The edge's admin listener, on host loopback. |
| `AIRLOCK_ENGINE_PORT` | `8080` | The engine, on host loopback, for its counters and UI. Development only: it bypasses the edge. |
| `AIRLOCK_ALLOW_ANONYMOUS` | `false` | Sets the edge's `identity.allow_anonymous`. |

TLS uses a development CA from `make certs` (run by `make up`), written to
`deploy/compose/.certs/`. `make up` also builds a Linux `airlockctl`
(`make ctl-linux`, into `deploy/compose/.bin/`), with which each client
container configures itself. To use the stack from the host, trust `ca.crt`:
`airlockctl ci env --ca-file deploy/compose/.certs/ca.crt` sets
`NODE_EXTRA_CA_CERTS`, `PIP_CERT`, `SSL_CERT_FILE` (Go, Ruby) and
`CARGO_HTTP_CAINFO` for you.
