#!/usr/bin/env bash
# Field trial F0 acceptance demo: the self-host bundle (deploy/selfhost).
# A clean Docker host goes from nothing to package fetches through a
# TLS-terminating reverse proxy, with generated secrets, a first admin
# account and the web UI; then a backup, and an upgrade that keeps
# everything.
#
#   demo/mf0.sh                 (what CI runs)
#   DEMO_PAUSE=1 demo/mf0.sh    stop after each step
#
# It also starts Forgejo and its runner (the forgejo profile); the runner
# pulls a node image from Docker Hub for its job.
#
# It runs beside the dev stack, as the compose project airlock-f0, with
# its data in a new temporary directory. A Caddy container stands in for
# your reverse proxy, and the fixture registry for the public registries
# (deploy/selfhost/test). It leaves the stack running; it prints how to
# stop it.

# shellcheck disable=SC2016 # The bash -c checks read their arguments as $1, $2…
cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
PROJECT=team-a/web
PKG=airlock-fixture-hello
# ──────────────────────────────────────────────────────────────────────────

DATA=$(mktemp -d "${TMPDIR:-/tmp}/airlock-f0.XXXXXX")
ENVF=$DATA.env
export AIRLOCK_ENV_FILE=$ENVF AIRLOCK_COMPOSE_FILES="-f compose.yaml -f test/compose.test.yaml"
EDGE=https://airlock.test:18943
CPU=https://airlock-cp.test:18943
FORGEJO=https://forgejo.test:18943
PROXY_IP=172.30.99.10 # test/compose.test.yaml
bundle() { deploy/selfhost/airlock.sh "$@"; }
# The proxy's CA, once it has made one; requests resolve the two names to
# this host, as your DNS would.
CA=$DATA.proxy-ca.crt
web() { curl -sS --resolve airlock.test:18943:127.0.0.1 --resolve airlock-cp.test:18943:127.0.0.1 --resolve forgejo.test:18943:127.0.0.1 --cacert "$CA" "$@"; }
sql() { docker compose -p airlock-f0 exec -T postgres psql -U airlock -d airlock -tAc "$1" | tr -d ' \r'; }
fetch() { code=$(web -H "Authorization: Bearer $1" -o /dev/null -w '%{http_code}' "$EDGE$2") || code=000; }
tarball() { echo "/npm/$PKG/-/$PKG-$1.tgz"; }
wait_until() {
  local limit=$1 start
  shift
  start=$(date +%s)
  until "$@" >/dev/null 2>&1; do
    [[ $(($(date +%s) - start)) -ge $limit ]] && return 1
    sleep 0.5
  done
}
# peek CMD...: run CMD as root over the data directory, read-only. The
# containers own most of it (uid 1000 and 70), as they would on TrueNAS,
# where you would read it as root.
peek() { docker run --rm -v "$DATA:/d:ro" -w /d alpine:3.22 "$@"; }
secrets_digest() { peek sh -c 'cat secrets/admin-token secrets/db-password secrets/snapshot-signing.key secrets/ca.key secrets/edge-token | sha256sum | cut -c1-16'; }
last_request() { peek tail -1 edge-log/requests.jsonl; }
last_ip() { last_request | sed -n 's/.*"source_ip":"\([^"]*\)".*/\1/p'; }

banner "Airlock field trial F0: the self-host bundle"
say "Until now Airlock ran as a development stack. deploy/selfhost runs it for real on one Docker host, such as a TrueNAS box. This demo shows that:"
say "  • two settings say where it lives: the URLs clients use (through your reverse proxy) and a data directory on the host"
say "  • the first start creates every secret and a first admin account; nothing secret is in the repository or the compose file"
say "  • package clients and people use it through a TLS-terminating reverse proxy, and fetches are recorded with the client's address, not the proxy's"
say "  • Forgejo and its runner come with it, so CI on the same host fetches through Airlock"
say "  • a backup dumps the databases; an upgrade rebuilds and restarts, keeping data, secrets and cache"

step "Settings"
say "A new, empty data directory, and an env file like deploy/selfhost/.env.example:"
cat >"$ENVF" <<ENV
AIRLOCK_PROJECT=airlock-f0
AIRLOCK_EDGE_URL=$EDGE
AIRLOCK_CP_URL=$CPU
AIRLOCK_DATA=$DATA
AIRLOCK_BIND=127.0.0.1
AIRLOCK_EDGE_PORT=18443
AIRLOCK_CP_PORT=18444
AIRLOCK_TRUSTED_PROXIES=$PROXY_IP
COMPOSE_PROFILES=forgejo
FORGEJO_URL=$FORGEJO
FORGEJO_PORT=13000
ENV
show cat "$ENVF"
check "the data directory starts empty" test -z "$(ls -A "$DATA")"

step "First start"
mkdir -p "$DATA/test-proxy" # The stand-in proxy's own data (not part of the bundle).
show bundle up
check "every service is up" bash -c 'test "$(docker compose -p airlock-f0 ps --status running -q | wc -l)" -ge 6'
show peek ls -ln secrets
check "secrets were generated, readable by their owner only" peek sh -c 'cd secrets && for f in admin-token db-password snapshot-signing.key ca.key cp.key edge-token admin-password; do test -s "$f" && test "$(stat -c %a "$f")" = 400 || exit 1; done'
secret_values=$(peek cat secrets/admin-token secrets/db-password)
check "no container's environment holds the admin token or database password" bash -c 'for c in $(docker compose -p airlock-f0 ps -q); do docker inspect "$c" --format "{{.Config.Env}}"; done | grep -F -f <(printf "%s\n" "$1") && exit 1; exit 0' _ "$secret_values"
users=$(peek cat config/users.yaml)
check "the users file has one account, admin" bash -c 'test "$(grep -c "^  - name:" <<<"$1")" = 1 && grep -q "name: admin" <<<"$1"' _ "$users"

step "Sign in, through the reverse proxy"
proxy_ca() { peek cat test-proxy/caddy/pki/authorities/local/root.crt >"$CA" 2>/dev/null && test -s "$CA"; }
wait_until 30 proxy_ca || true # The stand-in proxy makes its CA as it starts.
say "admin's password is in secrets/admin-password. Sign in to the web UI at $CPU/ui/:"
web -c "$DATA.jar" -o /dev/null -w '%{http_code}' --data-urlencode name=admin --data-urlencode "password=$(peek cat secrets/admin-password)" "$CPU/ui/login" >"$DATA.code" || true
check "admin signs in (HTTP $(cat "$DATA.code"), a redirect to the overview)" test "$(cat "$DATA.code")" = 303
check "the overview shows the database and the edge" bash -c 'p=$(curl -sS --resolve airlock-cp.test:18943:127.0.0.1 --cacert "$1" -b "$2" "$3/ui/"); grep -F "schema" <<<"$p" && grep -F "edge-1" <<<"$p"' _ "$CA" "$DATA.jar" "$CPU"
say "airlock.sh ctl runs airlockctl as the admin inside the stack: register the project, and refuse unregistered ones (a typo in a CI file then fails loudly):"
show bundle ctl project create "$PROJECT"
show bundle ctl settings set require-registered-project on

step "Fetch through the reverse proxy"
registered() { fetch "typo/web~ci-1" "/npm/$PKG"; test "$code" = 403; }
wait_until 60 registered || true
fetch "$PROJECT~ci-1" "/npm/$PKG"
check "$PROJECT fetches npm $PKG's metadata (HTTP $code)" test "$code" = 200
check "its download links use the public URL, $EDGE" bash -c 'curl -sS --resolve airlock.test:18943:127.0.0.1 --cacert "$1" -H "Authorization: Bearer $2~ci-1" "$3/npm/$4" | grep -F "\"tarball\":\"$3/npm/$4/-/"' _ "$CA" "$PROJECT" "$EDGE" "$PKG"
fetch "$PROJECT~ci-1" "$(tarball 1.0.0)"
check "and the 1.0.0 tarball (HTTP $code)" test "$code" = 200
ip=$(last_ip)
show last_request
check "recorded with the client's address ($ip), not the proxy's ($PROXY_IP)" bash -c 'test -n "$1" && test "$1" != "$2"' _ "$ip" "$PROXY_IP"
fetch "typo/web~ci-1" "/npm/$PKG"
check "an unregistered project is refused (HTTP $code)" test "$code" = 403
say "A client that reaches the edge's port directly cannot claim another address: only the proxy is trusted."
curl -sS -H "Authorization: Bearer $PROJECT~ci-2" -H "X-Forwarded-For: 203.0.113.66" -o /dev/null http://127.0.0.1:18443/npm/$PKG || true
check "a forged X-Forwarded-For from elsewhere is ignored (recorded $(last_ip))" bash -c 'test "$1" != 203.0.113.66' "_" "$(last_ip)"

step "CI on Forgejo, through Airlock"
say "The forgejo profile adds Forgejo and its runner, whose jobs run in their own Docker daemon. forgejo-admin's password is in secrets/forgejo-admin-password. The demo creates a repository whose workflow fetches $PKG through Airlock, as any CI job on this host would:"
FPW=$(peek cat secrets/forgejo-admin-password)
api() { web -u "forgejo-admin:$FPW" -H 'Content-Type: application/json' "$@"; }
check "forgejo-admin signs in to Forgejo's API through the proxy" bash -c 'test "$1" = forgejo-admin' _ "$(api "$FORGEJO/api/v1/user" | sed -n 's/.*"login":"\([^"]*\)".*/\1/p')"
api -o /dev/null -X POST -d '{"name":"hello-ci","auto_init":true,"default_branch":"main"}' "$FORGEJO/api/v1/user/repos" || true
# The workflow trusts the stand-in proxy's CA, which a real certificate
# would make unnecessary.
workflow=$(
  cat <<YAML
on: [push]
jobs:
  fetch:
    runs-on: docker
    steps:
      - name: Fetch $PKG through Airlock
        env:
          PROXY_CA: |
$(sed 's/^/            /' "$CA")
        run: |
          printf '%s' "\$PROXY_CA" >/tmp/ca.crt
          curl -fsS --cacert /tmp/ca.crt -H "Authorization: Bearer $PROJECT~forgejo-\${{ github.run_number }}" \\
            -o /tmp/hello.tgz $EDGE$(tarball 1.0.0)
          ls -l /tmp/hello.tgz
YAML
)
printf '%s\n' "$workflow" >"$DATA.workflow.yml"
show cat "$DATA.workflow.yml"
api -o /dev/null -X POST -d "{\"message\":\"CI through Airlock\",\"content\":\"$(printf '%s' "$workflow" | base64 | tr -d '\n')\"}" \
  "$FORGEJO/api/v1/repos/forgejo-admin/hello-ci/contents/.forgejo/workflows/fetch.yml" || true
run_status() { api "$FORGEJO/api/v1/repos/forgejo-admin/hello-ci/actions/tasks" | sed -n 's/.*"status":"\([a-z]*\)".*/\1/p' | head -1; }
finished() { case $(run_status) in success | failure | cancelled | skipped) return 0 ;; esac; return 1; }
say "Waiting for the runner to take the job (the first run pulls its node image into the runner's Docker):"
wait_until 600 finished || true
check "the workflow run succeeded (status: $(run_status))" test "$(run_status)" = success
forgejo_fetch() { test "$(sql "SELECT count(*) FROM ledger.usage_events WHERE identity = '$PROJECT~forgejo-1' AND kind = 'artifact' AND status = 200")" -ge 1; }
wait_until 60 forgejo_fetch || true
check "the ledger has the job's fetch, as $PROJECT~forgejo-1" forgejo_fetch

step "Back up"
show bundle backup
dump=$(find "$DATA/backups" -mindepth 1 -maxdepth 1 -type d | sort | tail -1)
check "the three databases are dumped: Airlock's, the engine's and Forgejo's" bash -c 'test -s "$1/airlock.dump" && test -s "$1/engine.dump" && test -s "$1/forgejo.dump"' _ "$dump"
check "the dump holds the project" bash -c 'docker run --rm -i postgres:17-alpine pg_restore -f - <"$1/airlock.dump" | grep -F "$2"' _ "$dump" "$PROJECT"

step "Upgrade"
say "airlock.sh upgrade REF backs up, checks out REF and runs up. Here the checkout stays where it is, so up alone rebuilds and restarts every service, as an upgrade would:"
before=$(secrets_digest)
pw=$(peek cat secrets/admin-password)
show bundle down
show bundle up
check "the secrets are the ones generated at first start" test "$(secrets_digest)" = "$before"
check "admin's password still signs in" bash -c 'test "$(curl -sS --resolve airlock-cp.test:18943:127.0.0.1 --cacert "$1" -o /dev/null -w "%{http_code}" --data-urlencode name=admin --data-urlencode "password=$2" "$3/ui/login")" = 303' _ "$CA" "$pw" "$CPU"
check "$PROJECT is still registered" bash -c 'deploy/selfhost/airlock.sh ctl project list | grep -F "$1"' _ "$PROJECT"
fetch "$PROJECT~ci-3" "$(tarball 1.0.0)"
cached() { test "$(sql "SELECT cache FROM ledger.usage_events WHERE identity = '$PROJECT~ci-3' AND kind = 'artifact'")" = hit; }
wait_until 60 cached || true # The edge ships events within seconds.
check "the tarball is served (HTTP $code), from the cache kept across the restart" bash -c 'test "$1" = 200' _ "$code"
check "the ledger records that fetch as a cache hit" cached

say "The stack is still running. Stop it with:"
cmd "AIRLOCK_ENV_FILE=$ENVF AIRLOCK_COMPOSE_FILES='$AIRLOCK_COMPOSE_FILES' deploy/selfhost/airlock.sh down"
summary F0
