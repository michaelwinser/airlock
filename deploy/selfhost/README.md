# Self-hosted Airlock

Airlock on one Docker host, behind your own TLS-terminating reverse proxy.
It was written for the field trial on TrueNAS SCALE (docs/FIELD_TRIAL.md),
but works on any host with Docker Compose. `demo/mf0.sh` runs it from
nothing on this machine and checks every step below.

What runs: PostgreSQL, the engine, the edge (package clients) and the
control plane (API and web UI). With the `forgejo` profile (on in
`.env.example`), it also runs Forgejo and a runner for CI on the same host. Images are built from this checkout on the
host; nothing is pulled from an Airlock registry.

## Install

1. **Get the code** on the host, for example in a dataset:
   ```sh
   git clone https://github.com/michaelwinser/airlock.git /mnt/tank/apps/airlock-src
   cd /mnt/tank/apps/airlock-src/deploy/selfhost
   ```
2. **Settings.** Copy `.env.example` to `.env` and set:
   - `AIRLOCK_EDGE_URL` and `AIRLOCK_CP_URL`, the HTTPS names your proxy
     will serve;
   - `AIRLOCK_DATA`, a directory (a dataset) for everything else.
3. **Start it:**
   ```sh
   ./airlock.sh up
   ```
   The first start creates the secrets, and an `admin` account whose
   password is in `$AIRLOCK_DATA/secrets/admin-password`.
4. **Point your reverse proxy** at the two ports (see below).
5. **Sign in** at `AIRLOCK_CP_URL/ui/` as admin. Add people to
   `$AIRLOCK_DATA/config/users.yaml`; the control plane reloads it when it
   changes. Hash a password with `./airlock.sh ctl auth hash-password`.

On TrueNAS SCALE 25.10, run these from a shell on the host (System →
Shell, or SSH) as root. The containers then show up under Apps as a
Docker Compose project named `airlock` (`AIRLOCK_PROJECT` changes it).

## The reverse proxy

| Name | Forward to | Notes |
|---|---|---|
| `AIRLOCK_EDGE_URL` | `http://<host>:18443` (`AIRLOCK_EDGE_PORT`) | Package clients. Pass `Authorization` through unchanged, allow large bodies and long responses (a cache miss waits for the upstream registry), and don't cache. |
| `FORGEJO_URL` | `http://<host>:13000` (`FORGEJO_PORT`) | Forgejo, with the `forgejo` profile. Allow large bodies (git pushes). |
| `AIRLOCK_CP_URL` | `https://<host>:18444` (`AIRLOCK_CP_PORT`) | The API and web UI. This port serves TLS with the bundle's own CA: trust `$AIRLOCK_DATA/secrets/ca.crt` with the server name `cp`, or turn verification off for this hop. |

Caddy, for example:

```
airlock.home.example {
	reverse_proxy <host>:18443
}
airlock-cp.home.example {
	reverse_proxy https://<host>:18444 {
		transport http {
			tls_trust_pool file /path/to/ca.crt
			tls_server_name cp
		}
	}
}
```

For nginx, use `proxy_pass https://<host>:18444;` with
`proxy_ssl_trusted_certificate /path/to/ca.crt; proxy_ssl_verify on;
proxy_ssl_name cp;`. Set `proxy_buffering off` and `client_max_body_size 0`
for the edge.

**Client addresses.** Out of the box, every fetch is recorded with the
proxy's address. To record the client's address instead:
1. Fetch something once.
2. Read the `source_ip` of the last line of
   `$AIRLOCK_DATA/edge-log/requests.jsonl`: that is the proxy, as the edge
   sees it.
3. Put it in `AIRLOCK_TRUSTED_PROXIES` and run `./airlock.sh up`.

Trust only that address. Whatever is trusted may claim any client address
in `X-Forwarded-For`.

## Package clients

The edge URL works like the development stack's
(`https://localhost:8443`), with your name instead. For example, a CI job
or a shell:

```sh
airlockctl setup all --url https://airlock.home.example --project team-a/web
```

docs/ci.md has the details for each ecosystem.

Every project must be registered before it can fetch:
```sh
./airlock.sh ctl project create team-a/web
./airlock.sh ctl settings set require-registered-project on
```
With that setting on, a project name with a typo is refused rather than
recorded as a new project. Identity is asserted: anyone who can reach the
edge can name any project. Keep the edge on a network you trust; verified
identity is M10.

## Forgejo and CI

With `COMPOSE_PROFILES=forgejo`, `up` also starts:
- Forgejo, with its data in `$AIRLOCK_DATA/forgejo` and its database
  beside Airlock's;
- one runner (`airlock-runner`), whose jobs run in a Docker daemon of
  their own (the `dind` service, privileged), not the host's.

The first start creates `forgejo-admin`, with its password in
`$AIRLOCK_DATA/secrets/forgejo-admin-password`. Sign-up is off: the admin
adds accounts. Cloning is over HTTPS, through the proxy (SSH is off).

Jobs run on the labels in `RUNNER_LABELS`: `docker` and `ubuntu-latest`,
both `node:22-bookworm` by default. They reach Airlock and Forgejo by
their public names, so the host's DNS must resolve those names. A job
fetches through Airlock like any CI job, with the edge URL and a
`project~build` identity (docs/ci.md). To change the labels after the
first start:
1. Edit `RUNNER_LABELS`.
2. Delete `$AIRLOCK_DATA/runner/config.yaml`.
3. Run `./airlock.sh up`.

## Operating it

| | |
|---|---|
| `./airlock.sh status` | The containers, and `airlockctl status`. |
| `./airlock.sh logs [service]` | Follow the logs. |
| `./airlock.sh ctl ARGS` | Any `airlockctl` command, as the admin. |
| `./airlock.sh backup` | Dump the databases (Airlock's, the engine's, and Forgejo's) to `$AIRLOCK_DATA/backups/<time>/`. Schedule it, for example as a TrueNAS cron job. |
| `./airlock.sh upgrade REF` | Back up, check out `REF` (a tag or commit), rebuild and restart. The control plane migrates its database as it starts. |
| `./airlock.sh down` | Stop. Everything is kept in `$AIRLOCK_DATA`. |

**Backups.** `$AIRLOCK_DATA` is everything. Snapshots of the dataset are
good backups, apart from PostgreSQL's files while it is running: for those,
rely on the dumps that `backup` writes. To restore:
1. Stop the stack, and empty `$AIRLOCK_DATA/postgres`.
2. Run `./airlock.sh up`, then load each dump:
   ```sh
   docker compose -p airlock exec -T postgres pg_restore -U airlock -d airlock --clean --if-exists < airlock.dump
   ```
   and likewise for `engine`.

**Secrets** are in `$AIRLOCK_DATA/secrets` and are made once. Don't lose:
- `snapshot-signing.key`: the edge would refuse new policy snapshots until
  given the new public key;
- `db-password`.

The control plane's internal certificate is renewed by `up` when it has
less than 30 days left.

## What is not here yet

Published images, and single sign-on (M10).
