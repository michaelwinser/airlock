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
| `trusted_proxies` | none | Addresses or CIDRs of reverse proxies in front of the edge (`AIRLOCK_TRUSTED_PROXIES`, comma-separated). A request from one is recorded with the client address it forwarded: the nearest `X-Forwarded-For` entry that is not itself a trusted proxy. Requests from anywhere else are recorded with their peer's address, whatever they send. |
| `engine.url` | `http://127.0.0.1:8080` | The engine's internal address. No path. |
| `engine.response_header_timeout` | `2m` | How long to wait for the engine to start answering. A cache miss includes the engine's upstream fetch, so keep it generous. Bodies then stream without a deadline. |
| `engine.dial_timeout` | `5s` | Connection timeout to the engine. |
| `engine.access_log` | none | The engine's access log (`PROXY_ACCESS_LOG_PATH`), read to learn whether each artifact was a cache hit or miss. The edge needs read access (same uid in the dev stack). It follows rotation and truncation. Empty: events say `cache: unknown`. |
| `control_plane.url` | none | airlock-cp's URL, such as `https://cp:8444`: where usage events go. https, or http only to loopback. Empty: no events are shipped (logged at `WARN`). |
| `control_plane.token_file` | none | File holding the edge's token, from `airlockctl edge token <edge> --out FILE`. Required with `control_plane.url`. |
| `control_plane.ca_file` | none | PEM CA added to the system roots for the control plane's certificate. |
| `control_plane.snapshot_public_key_file` | none (required with `control_plane.url`) | The control plane's snapshot signing public key (PEM), the public half of its `snapshot.signing_key_file`. Snapshots it does not verify are refused. |
| `snapshot.path` | `/var/lib/airlock/snapshot.json` | Where the edge keeps the last good snapshot, so it starts deciding with the control plane down. Its directory must be writable. If the control plane's database is ever replaced, revisions restart and the edge refuses them as older: delete this file and restart the edge. |
| `snapshot.interval` | `10s` | Time between snapshot polls (1s to 5m). Setting changes reach the edge within about this long. |
| `snapshot.stale_after` | `60s` | How long after the control plane last answered a poll the policy's fail mode applies to versions not yet cached (DESIGN §7.4): `closed` refuses them, `open` admits them with a warning. At least `snapshot.interval`. |
| `engine.config_path` | `/run/engine/engine.yaml` | The file the engine starts with (its `-config`). The edge renders it from policy and applies it with `proxy reload` (ADR-0015). Its directory is shared with the engine, private to their account (uid 1000), and also holds the control socket and `airlock-secrets.json`, the secrets the edge shares with the engine. Required with `control_plane.url`. |
| `engine.control_socket` | `/run/engine/control.sock` | The engine's `--control-socket`. |
| `engine.cli` | `/usr/local/bin/proxy` | The engine's CLI, shipped unmodified in the edge image, run for `config test`, `reload` and `status`. |
| `engine.base_config` | none | The operator's engine configuration file (storage, upstreams, credentials), which the rendered file starts from. It may not set `denylist`, `cooldown` or `scanning`, which the edge renders. Empty: the engine's environment (`PROXY_*`) configures the rest, as in the dev stack. |
| `admission.listen` | `127.0.0.1:9091` | Address of the admission listener, which the engine calls on every cache miss (its scanner contract). Only the engine should reach it; requests carry a bearer token from `airlock-secrets.json`. |
| `admission.url` | `http://127.0.0.1:9091/_airlock/admission` | How the engine reaches it, registered as the engine's scanner. The engine reads it only at start: after changing it, run `airlock-edge render-engine-config` and restart the engine. |
| `admission.timeout` | `30s` | How long the engine waits for a verdict (1s to 5m); a timeout refuses. |
| `admission.scanners` | none | YAML only. Artifact scanners admission calls on every cache miss it admits (DESIGN §7.6), each `{name, url, token, timeout, ecosystems}`: a unique name (lower-case letters, digits, hyphens; not `airlock`), an http(s) URL speaking the engine's scanner contract (without credentials), an optional bearer `token` (a secret), a `timeout` (default `admission.timeout` less 5s, and at least 1s under it), and the ecosystems it scans (`cargo`, `gem`, `golang`, `npm`, `pypi`; empty for all). They run concurrently, given the engine's request as it came; any refusing, failing or timing out refuses the artifact (fail closed), and every verdict is shipped to the control plane (`airlockctl why`). The engine reads its scanning setup only at start. The fixtures stack adds the fixture scanner (`deploy/compose/edge.fixtures.yaml`). The edge also has them scan again, from the engine's cache, the artifacts scan rules ask for (`require.scan`, DESIGN §7.6): scanners fetch those from the edge's admission listener, at the host of `admission.url`, so they must be able to reach it. |
| `admission.fetch_base_url` | `engine.url` when scanners are set | How scanners reach the engine to fetch the artifact (the engine's `scanning.fetch_base_url`, whose `/_internal/scan-fetch` route the edge never serves). Scanners must be able to reach it; keep it off networks package clients use. |
| `spool.dir` | `/var/lib/airlock/spool` | Durable outbox for events the control plane has not accepted yet. Keep it on a persistent volume. |
| `spool.max_bytes` | `1073741824` (1 GiB) | Spool size limit (at least 1 MiB). When full, new events are dropped and counted in `airlock_edge_events_total{result="dropped"}`; package requests are never held up. |
| `identity.allow_anonymous` | `false` | Admit requests that name no project, recorded as anonymous. A rollout switch only; it is logged at `WARN` on startup. Requests with an invalid identity are refused regardless. |
| `request_log.path` | `-` | File the request log is appended to, one JSON object per request; `-` is standard output. Application logs always go to standard error. |
| `help_url` | the repository's `docs/ecosystems.md` | Link included in every refusal a client sees. |

The engine's `base_url` must be the edge's public URL, so that the download
links it writes into metadata send clients back through the edge
(docs/engine.md).

**The engine's file.** With a control plane, the edge owns the engine's
`denylist`, `cooldown` and `scanning` (ADR-0015). Run
`airlock-edge render-engine-config -config <file>` before the engine
starts (an init container, or compose's `engine-config` service): it
writes `engine.config_path` from the kept snapshot, or with nothing denied
if there is none, and exits. Start the engine with
`serve -config <engine.config_path> --control-socket <engine.control_socket>`.
From then on the edge renders the file from each new snapshot, has the
engine check it (`proxy config test`), writes it, reloads the engine and
compares the engine's denylist entry count. A file the engine refuses is
kept beside the live one as `engine.yaml.rejected`, the previous file is
put back, and `airlock_edge_engine_config_ok` drops to 0. A denied version
whose package URL the engine would refuse is left out of the denylist and
logged, since one bad entry would stop every later change; admission still
refuses it on a cache miss.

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
| `outcome` | `forwarded`, `no_identity`, `invalid_identity`, `unregistered_project`, `not_found`, `method_not_allowed`, `upstream_error` or `client_closed`. |
| `source_ip`, `user_agent` | The client's address (the connection's peer, or the forwarded address when the peer is in `trusted_proxies`) and its `User-Agent`. |

### Metrics

On `admin_listen`, labels from closed sets only (ARCH-OBS-2):

- `airlock_edge_gateway_requests_total{ecosystem, outcome}` (outcome `build` is a build endpoint, docs/ci.md)
- `airlock_edge_gateway_request_duration_seconds{ecosystem}`
- `airlock_edge_gateway_request_log_errors_total`
- `airlock_edge_snapshot_polls_total{result}`: `updated`, `unchanged`, `stale` or `invalid` (refused), `error`
- `airlock_edge_snapshot_revision`: the snapshot in use (0 for none)
- `airlock_edge_snapshot_contact_age_seconds`: since the control plane last answered a poll (-1 for never). Alert when it grows: the edge is deciding from an old snapshot.
- `airlock_edge_snapshot_schema`: 2, or 1 when the control plane is older than M4 and sends no policy (0 for none)
- `airlock_edge_policy_rules`: rules in the policy the edge enforces (0 when none is in force)
- `airlock_edge_advisory_index_fetches_total{result}`: `updated`, `invalid` (refused: not the digest the snapshot names), `error`
- `airlock_edge_engine_config_applies_total{result}`: `applied`, `unchanged`, `refused` (by the engine), `error` (engine unreachable)
- `airlock_edge_engine_config_ok`: 1 when the engine runs the file rendered from the current snapshot. Alert when 0.
- `airlock_edge_engine_denylist_entries`: as the engine reported after the last reload
- `airlock_edge_admissions_total{result, why}`: verdicts on cache misses; `why` is `no_policy`, `decision`, `rule`, `pending` (an approval rule matched), `stale` (refused: control plane unreachable, fail closed), `stale_open`, `allowed` or `invalid`
- `airlock_edge_build_uploads_total{kind, result}`: build metadata (`kind="metadata"`) and declared files (`declared`) CI jobs sent to the edge, `accepted` or `refused` (docs/ci.md)
- the Go runtime and process collectors.

## airlock-cp

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:8444` | Address for the API (`/v1`), `/healthz`, `/readyz` (the database answers within 3 s) and `/metrics`. |
| `tls.cert_file` | none | PEM certificate served on `listen`. Required unless `tls.disabled`. |
| `tls.key_file` | none | Its private key. |
| `tls.disabled` | `false` | Serve plain HTTP, for a control plane behind a TLS-terminating proxy. |
| `database.url` | none (required) | PostgreSQL URL, such as `postgres://airlock:…@db:5432/airlock`. It holds a password: set it with `AIRLOCK_DATABASE_URL`, not in the file. Never logged. |
| `database.max_conns` | `0` (pgx's default: the larger of 4 and the CPU count) | Connection pool size, at most 1000. |
| `snapshot.signing_key_file` | none (required) | ed25519 private key (PEM, PKCS #8) that signs the snapshots edges pull. Create one with `openssl genpkey -algorithm ed25519 -out snapshot-signing.key` and give edges its public half (`openssl pkey -in snapshot-signing.key -pubout -out snapshot-signing.pub`). Keep it secret: anyone holding it can tell edges what to do. The dev stack's is in `deploy/compose/.certs/`, made by `make certs`. |
| `ledger.hot` | `0` (forever) | How long raw usage events stay in PostgreSQL, such as `90d`: 0, or at least `30d`. Set, the archive sweep moves each month that ended longer ago than this to storage as Parquet and drops it from PostgreSQL (docs/archive.md), and events older than it are refused. Needs `storage.url`. |
| `ledger.archive` | `0` (forever) | How long archived raw events are kept. |
| `ledger.daily` | `0` (forever) | How long daily rollups are kept. |
| `ledger.builds` | `0` (forever) | How long build manifests are kept. |
| `ledger.summary` | `0` (forever) | How long the usage summary ("who used X") is kept. |
| `jobs.workers` | `2` | Background jobs (DESIGN §4.3) this replica runs at once, 1 to 64. Every replica runs jobs; one at a time runs the schedules. |
| `jobs.poll_interval` | `1s` | How often idle workers and the scheduler look for work, 100ms to 1m. |
| `vuln.enabled` | `true` | Sync vulnerability advisories from OSV (DESIGN §6.8). Off, nothing is fetched and status shows no feeds. |
| `vuln.osv_url` | `https://osv-vulnerabilities.storage.googleapis.com` | Base URL of OSV's data export, or a mirror of it with the same layout (`<ecosystem>/all.zip`, `modified_id.csv`, `<ID>.json`). The fixtures stack points it at `test/fixtureregistry`. |
| `vuln.ecosystems` | `[Go, crates.io, PyPI, RubyGems, npm]` | OSV ecosystems to sync, by OSV's names. YAML only. |
| `vuln.sync_interval` | `15m` | How often to read what changed, 5s to 24h. The fixtures stack uses `10s`. |
| `webhooks.url` | none (off) | An http or https URL that receives every event as a POST: the endpoint named `default` (docs/webhooks.md). Treated as a secret, since receivers often put a token in it: never logged or shown. The fixtures stack points it at `test/fixtureregistry`. |
| `webhooks.secret` | none (unsigned) | Signs deliveries to `webhooks.url` per Standard Webhooks: `whsec_` and a base64 key of 24 to 64 bytes (`echo whsec_$(openssl rand -base64 32)`). A secret. |
| `webhooks.endpoints` | none | YAML only. Further endpoints, each `{name, url, secret, events}`: a unique name (lower-case letters, digits, hyphens; not `default` when `webhooks.url` is set), a URL, an optional secret, and the event types it wants (exact names, prefixes such as `finding.*`, or `*`; empty for all). |
| `upstream.enabled` | `true` | Read release data (DESIGN §7.5): each version's publish time (`version.published`), and new releases of packages in use, which policy decides before any build fetches them. Off, publish times are unknown and new releases are decided on first fetch. |
| `upstream.source` | `registries` | `registries` asks each registry's API, at `upstream.registries.*`; `ecosystems` asks ecosyste.ms, a public index of the registries (ADR-0017). |
| `upstream.poll_every` | `1h` | How often each package's releases are read, 1s to 7d. The fixtures stack uses `5s`. |
| `upstream.window` | `30d` | Packages edges served within it are read, and releases published within it are added to the catalog, 1h to 365d. Older releases are not added, so a package's first read does not put its whole history up for decision. |
| `upstream.registries.npm`, `.pypi`, `.cargo`, `.gem`, `.go` | the public registry | API base URLs for `upstream.source: registries` (an http or https URL without credentials): `https://registry.npmjs.org`, `https://pypi.org`, `https://crates.io`, `https://rubygems.org`, `https://proxy.golang.org`. Point them at an internal mirror if the control plane cannot reach the public registries. The fixtures stack points them at `test/fixtureregistry`. |
| `dtrack.url` | none (off) | Dependency-Track's API server, such as `https://dtrack.example.com` (DESIGN §7.6). Set, finished builds' SBOMs go to it and its findings come back as source `dtrack`; needs `vuln.enabled`. Built and checked nightly against Dependency-Track 4.14 (REST API v1). A secret: never logged. The fixtures stack points it at the fake in `test/fixtureregistry`. |
| `dtrack.api_key` | none | An API key of a Dependency-Track team with `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD`, `VIEW_PORTFOLIO` and `VIEW_VULNERABILITY` (the Automation team's, with the last two added). Required with `dtrack.url`. A secret. |
| `dtrack.pull_every` | `1h` | How often findings and analyses are read back (job `dtrack.pull`), 10s to 7d; `airlockctl dtrack sync` reads them at once. The fixtures stack uses `10s`. |
| `dtrack.upload_delay` | `1m` | How long after a build says it finished (`airlockctl ci end`) its SBOM is uploaded, 0 to 1h, so that what it fetched last has reached the ledger. The fixtures stack uses `2s`. |
| `storage.url` | none (off) | Where exports and ledger archives are kept (ADR-0019), in the engine's `storage.url` forms: `file:///path` for a directory (created if missing), or `s3://bucket` for S3, with `?region=…`, and for an S3-compatible store `endpoint=https://…&use_path_style=true`. S3 credentials come from the standard `AWS_*` environment variables, as for the engine. Unset, exports and the archive sweep say storage is not configured. A secret (an S3-compatible URL can carry credentials): never logged. The dev stack uses `file:///var/lib/airlock/storage` on a volume. S3 is tested nightly against an S3-compatible server (`test/s3/start.sh`). |
| `storage.link_ttl` | `15m` | How long a download link is valid, 1m to 24h. For S3 a link is a presigned URL; for a directory it is a link below `/downloads/` on the control plane's address, signed with the snapshot signing key, which serves the file without any other credential. |
| `auth.admin_token` | none (required) | Bearer token with every permission, at least 32 characters, for automation and the CLI. Set it with `AIRLOCK_AUTH_ADMIN_TOKEN`. Never logged. |
| `auth.users_file` | none (sign-in off) | The people who may sign in (ADR-0020): a YAML file of `users`, each with a `name` (1 to 64 lowercase letters, digits, `.`, `-`, `_`), a `password_hash` (bcrypt, cost 10 or more; `airlockctl auth hash-password` writes one) and `roles` (`viewer`, `developer`, `policy-admin`, `admin`, or `approver:<group>` for a group that approval rules name). Read at start, where a problem stops the control plane, and again whenever it changes, where a problem keeps the last good file and is logged. |
| `auth.session_ttl` | `12h` | How long a sign-in lasts, 5m to 30d. |

The `ledger.*` settings are shown by `airlockctl status`. Of them only
`ledger.hot` acts so far (M9a): it moves raw events out of PostgreSQL to
the archive, deleting nothing. The other tiers keep everything, whatever
they say. Durations take `s`, `m`, `h` or `d`.

The first sync of each ecosystem downloads OSV's whole export for it;
later syncs read only what changed. With the five day-one ecosystems
that is about 290 MB of downloads (npm's is 230 MB), about 280,000
advisories and 560 MB in PostgreSQL, and took 45 seconds on a laptop
(December 2026). Downloads are staged in the system temporary directory.
Changing `vuln.osv_url` does not start the feeds over: they continue
from where they were.

At startup airlock-cp connects (10 s timeout), applies any migrations not
yet applied (under an advisory lock, so replicas take turns) and only then
serves. It exits if either fails.

## airlockctl

`airlockctl setup` and `airlockctl ci env` read `AIRLOCK_URL`,
`AIRLOCK_PROJECT`, `AIRLOCK_BUILD` and `AIRLOCK_CA_FILE` when the matching
flag is absent; [ci.md](ci.md) lists every flag and default.

Commands that query the control plane (`airlockctl status`,
`airlockctl project create|list|show`, `airlockctl edge create|list|token`,
`airlockctl package users`, `airlockctl usage`, `airlockctl build list|show`,
`airlockctl anomaly list`, `airlockctl settings show|set`)
take:

| Flag | Variable | Meaning |
|---|---|---|
| `--server` | `AIRLOCK_SERVER` | The control plane's URL, such as `https://localhost:8444`. HTTPS, or plain HTTP to a loopback address only. |
| `--token` | `AIRLOCK_TOKEN` | An API token. Prefer the variable: a flag ends up in shell history. |
| `--ca-file` | `AIRLOCK_CA_FILE` | An extra CA certificate to trust, such as `deploy/compose/.certs/ca.crt`. |
| `-o`, `--output` | | `text` (default) or `json`, which is the API's JSON unmodified. |

## airlock-clamav

The reference artifact scanner (ADR-0018): add it to an edge's
`admission.scanners` (`url: http://<host>:8080/scan`). It fetches each
artifact from the request's `fetch_url` and streams it to `clamd`
(`INSTREAM`); a signature refuses the artifact with the signature's name,
and anything that stops a scan (the fetch, clamd, the size limit) answers
HTTP 502, which Airlock records as an error and refuses (fail closed).
`GET /healthz` asks clamd for `PONG`. It reads the environment only:

| Variable | Default | Meaning |
|---|---|---|
| `AIRLOCK_CLAMAV_LISTEN` | `:8080` | Where it serves `/scan` and `/healthz`. |
| `AIRLOCK_CLAMAV_CLAMD` | `tcp://127.0.0.1:3310` | clamd: `tcp://host:port` or `unix:///path/to/clamd.sock`. |
| `AIRLOCK_CLAMAV_TOKEN_FILE` | none | A file holding the bearer token scan requests must carry; set the scanner's `token` on the edge to match. |
| `AIRLOCK_CLAMAV_MAX_BYTES` | `104857600` (100 MiB) | The largest artifact it scans; a larger one is an error, so it is refused. Set clamd's `StreamMaxLength` at least as high. |
| `AIRLOCK_CLAMAV_TIMEOUT` | `20s` | One scan, fetch included. Keep it under the edge's scanner timeout. |

To try it against a clamd with only Airlock's test signature (which finds
the EICAR test file, as `Airlock.Test.EICAR.UNOFFICIAL`):

```
mkdir -m 777 /tmp/clamdb && cp test/clamav/airlock-test.ndb /tmp/clamdb/
docker run -d --name clamd -e CLAMAV_NO_FRESHCLAMD=true -p 127.0.0.1:3310:3310 -v /tmp/clamdb:/var/lib/clamav clamav/clamav-debian:1.4
CLAMD_ADDRESS=127.0.0.1:3310 go test -tags clamav -run TestRealClamd ./internal/clamav/
```

## Development stack

`deploy/compose/` reads these from the environment when you run `make up`:

| Variable | Default | Meaning |
|---|---|---|
| `UPSTREAM` | `fixtures` | `fixtures` (test/fixtureregistry) or `public` (the real registries). A make variable. |
| `CLAMAV` | empty | `CLAMAV=1` adds clamd and airlock-clamav (`compose.clamav.yaml`), and makes ClamAV the edge's only scanner (`edge.clamav.yaml`, in place of the fixture scanner). clamd downloads ClamAV's signatures when it first starts, which takes minutes. A make variable. |
| `AIRLOCK_PORT` | `8443` | The edge, on host loopback: `https://localhost:$AIRLOCK_PORT`. |
| `AIRLOCK_ADMIN_PORT` | `9090` | The edge's admin listener, on host loopback. |
| `AIRLOCK_ENGINE_PORT` | `8080` | The engine, on host loopback, for its counters and UI. Development only: it bypasses the edge. |
| `AIRLOCK_ALLOW_ANONYMOUS` | `false` | Sets the edge's `identity.allow_anonymous`. |
| `AIRLOCK_CP_PORT` | `8444` | The control plane's API, on host loopback: `https://localhost:$AIRLOCK_CP_PORT`. |
| `AIRLOCK_ADMIN_TOKEN` | `dev-admin-token-0123456789abcdef` | The control plane's `auth.admin_token`. Development only. |

The dev stack's web UI (`https://localhost:8444/ui/`) has five development
accounts in `deploy/compose/users.yaml`, each with the password
`<name>-dev-password`: `ada` (admin), `alice` (`approver:security`), `dev`
(developer), `pat` (policy-admin) and `vera` (viewer). Development only.

The control plane's database (`airlock`) lives on the same PostgreSQL server
as the engine's (`engine`); the `cp-db` service creates it when missing.
To use the API from the host:

```
export AIRLOCK_SERVER=https://localhost:8444 AIRLOCK_TOKEN=dev-admin-token-0123456789abcdef \
       AIRLOCK_CA_FILE=deploy/compose/.certs/ca.crt
bin/airlockctl status
```

TLS uses a development CA from `make certs` (run by `make up`), written to
`deploy/compose/.certs/`. `make up` also builds a Linux `airlockctl`
(`make ctl-linux`, into `deploy/compose/.bin/`), with which each client
container configures itself. To use the stack from the host, trust `ca.crt`:
`airlockctl ci env --ca-file deploy/compose/.certs/ca.crt` sets
`NODE_EXTRA_CA_CERTS`, `PIP_CERT`, `SSL_CERT_FILE` (Go, Ruby) and
`CARGO_HTTP_CAINFO` for you.
