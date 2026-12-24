#!/usr/bin/env bash
# M2 acceptance demo: a durable history of who fetched what.
#
#   demo/m2.sh                         real registries (npmjs, PyPI, ...)
#   DEMO_UPSTREAM=fixtures demo/m2.sh  offline, synthetic packages (what CI runs)
#   DEMO_PAUSE=1 demo/m2.sh            stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).

cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
# The project the CI builds belong to, and a misspelling of it.
PROJECT=team-a/payments-api
TYPO=team-a/payment-api
BUILD=build-$(date +%H%M%S)
OUTAGE_BUILD=$BUILD-outage
# One line per ecosystem: client | package | version.
PUBLIC_PACKAGES=(
  "npm    | is-number    | 7.0.0"
  "pypi   | six          | 1.17.0"
  "golang | rsc.io/quote | v1.5.2"
  "cargo  | itoa         | 1.0.11"
  "gem    | rainbow      | 3.1.1"
)
FIXTURE_PACKAGES=(
  "npm    | airlock-fixture-hello       | 1.1.0"
  "pypi   | airlock-fixture-hello       | 1.1.0"
  "golang | fixtures.airlock.test/hello | v1.1.0"
  "cargo  | airlock-fixture-hello       | 1.1.0"
  "gem    | airlock-fixture-hello       | 1.1.0"
)
DEMO_UPSTREAM=${DEMO_UPSTREAM:-public}
# ──────────────────────────────────────────────────────────────────────────

source demo/stack.sh
stack_init
# airlockctl reaches the control plane with the dev stack's admin token.
export AIRLOCK_SERVER=https://localhost:8444 AIRLOCK_CA_FILE=$CA
export AIRLOCK_TOKEN=${AIRLOCK_ADMIN_TOKEN:-dev-admin-token-0123456789abcdef}
ctl() { bin/airlockctl "$@"; }

# wait_until LIMIT CMD...: retry CMD every half second for up to LIMIT
# seconds; sets $waited to the seconds it took. Returns CMD's last status.
wait_until() {
  local limit=$1 start
  shift
  start=$(date +%s)
  until "$@" >/dev/null 2>&1; do
    if [[ $(($(date +%s) - start)) -ge $limit ]]; then
      waited=$(($(date +%s) - start))
      return 1
    fi
    sleep 0.5
  done
  waited=$(($(date +%s) - start))
}

# lists_user PURL@VERSION BUILD: package users lists PROJECT with BUILD.
lists_user() {
  local out
  out=$(ctl package users "$1" -o json) || return 1
  grep -q "\"path\":\"$PROJECT\"" <<<"$out" && grep -q "\"name\":\"$2\"" <<<"$out"
}

# is_code CODE IDENTITY PATH: a GET of PATH as IDENTITY answers CODE.
is_code() { test "$(code_as "$2" "$3")" = "$1"; }
# failed_more N: the edge has failed to ship more than N times.
failed_more() { test "$(edge_metric airlock_edge_ship_failures_total)" != "$1"; }

sql() { "${compose[@]}" exec -T postgres psql -U airlock -d airlock -tAc "$1" | tr -d ' \r'; }
edge_metric() { curl -fsS "$ADMIN/metrics" | awk -v m="$1" '$1 == m { print $2 }'; }
code_as() { curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" -u "$1:x" "$EDGE/$2"; }

banner "Airlock M2: a history of who fetched what"
say "M2 adds Airlock's control plane. The edge from M1 now ships a record of every package it serves to the control plane, which keeps a durable ledger of which projects and builds used which package versions. This demo shows that:"
say "  • after a CI build installs a package, the control plane can say who used it, within 30 seconds, for all five ecosystems"
say "  • you can look at a project's history, and at exactly what one build fetched"
say "  • if the control plane goes down, builds keep installing, and nothing is lost or counted twice"
say "  • a misspelled project name can be refused within a minute of an operator switching that on"
say "  • a project suddenly used from a new network is flagged"
note "Identity is still asserted (taken on trust); verified tokens come in M10."

step "Start the stack from nothing"
show make reset UPSTREAM="$DEMO_UPSTREAM"
show make up UPSTREAM="$DEMO_UPSTREAM"
show make build
say "The stack now has the control plane (airlock-cp, with PostgreSQL) beside the edge. An enrolment step gave the edge its own token to talk to it, named dev-edge:"
show ctl status
check "the control plane is up and its database migrated" grep -q "Database *ok" <<<"$(ctl status)"
check "and it knows the edge, dev-edge" grep -q "dev-edge" <<<"$(ctl status)"

step "Register the project"
say "Projects appear in the ledger as soon as a build names them. Registering one records that it is real, which matters later in this demo:"
show ctl project create "$PROJECT"
show ctl project list
check "$PROJECT is registered" grep -q "^$PROJECT .*[0-9]" <<<"$(ctl project list)"

i=0
PURLS=()
for line in "${PACKAGES[@]}"; do
  package_line "$line"
  eco=$(client_eco "$client")
  step "$(client_name "$client") installs $pkg as $PROJECT~$BUILD"
  install "$client" "$pkg" "$version" "$PROJECT~$BUILD" || true
  check "$(client_name "$client") installed $pkg $version (got ${installed:-nothing})" test "$installed" = "$version"
  purl=$(reqlog | grep "\"build\":\"$BUILD\"" | grep "\"ecosystem\":\"$eco\"" | grep '"kind":"artifact"' | field purl | head -n 1 || true)
  PURLS[i]=$purl
  i=$((i + 1))
  say "The edge recorded the download as $purl $version. Who uses it, according to the control plane?"
  wait_until 30 lists_user "$purl@$version" "$BUILD" && listed=yes || listed=no
  show ctl package users "$purl"
  check "within 30 s, package users lists $PROJECT and $BUILD (after ${waited}s)" test "$listed" = yes
done

step "A project's history, and one build's"
say "The same ledger answers the question the other way round: what has this project used? One row per package version, with how many of its builds used it:"
show ctl usage "$PROJECT"
usage=$(ctl usage "$PROJECT")
for p in "${PURLS[@]}"; do
  check "usage includes $p" grep -q "^$p " <<<"$usage"
done
note "With real packages it also lists their dependencies (rsc.io/quote brings two): the ledger records every download, not just what was asked for."
say "And every build, with exactly what it fetched. This is the start of a per-build bill of materials (SBOMs come in M5):"
show ctl build list "$PROJECT"
show ctl build show "$PROJECT~$BUILD"
for p in "${PURLS[@]}"; do
  check "build $BUILD fetched $p" grep -q "^$p " <<<"$(ctl build show "$PROJECT~$BUILD")"
done

step "The control plane goes down; builds do not notice"
say "The edge never asks the control plane anything while serving a package, so stopping it must not break a build. Stopping airlock-cp:"
failures=$(edge_metric airlock_edge_ship_failures_total)
show "${compose[@]}" stop cp
package_line "${PACKAGES[0]}"
install "$client" "$pkg" "$version" "$PROJECT~$OUTAGE_BUILD" || true
check "$(client_name "$client") still installed $pkg $version from the cache (got ${installed:-nothing})" test "$installed" = "$version"
wait_until 30 failed_more "$failures" || true
segments=$(edge_metric airlock_edge_spool_segments)
check "the edge could not deliver, so it kept the records on disk (spool segments: ${segments:-?})" test "${segments:-0}" != 0
say "Starting the control plane again. The edge delivers what it kept on its next attempt (it backs off, up to 30 seconds between tries):"
show "${compose[@]}" start cp
wait_until 60 ctl status || true
# The ledger records package downloads; index and metadata requests are
# only in the request log.
served=$(reqlog | grep "\"build\":\"$OUTAGE_BUILD\"" | grep '"outcome":"forwarded"' | grep -c '"kind":"artifact"' || true)
ledgered() { test "$(sql "SELECT count(*) FROM ledger.usage_events WHERE identity = '$PROJECT~$OUTAGE_BUILD'")" -ge "$served"; }
wait_until 60 ledgered || true
recorded=$(sql "SELECT count(*) FROM ledger.usage_events WHERE identity = '$PROJECT~$OUTAGE_BUILD'")
show ctl build show "$PROJECT~$OUTAGE_BUILD"
check "nothing was lost or doubled: the edge served $served package download(s) for $OUTAGE_BUILD and the ledger has $recorded" test "$served" -gt 0 -a "$recorded" = "$served"

step "Catching a misspelled project name"
say "Asserted identity means a typo in a CI configuration ($TYPO for $PROJECT) silently files usage under a project that does not exist. An operator can have edges refuse projects that are not registered. Today any name is accepted:"
check "$TYPO is accepted (HTTP $(code_as "$TYPO~b1" "npm/$pkg"))" test "$(code_as "$TYPO~b1" "npm/$pkg")" = 200
show ctl settings set require-registered-project on
say "Edges learn settings from a signed snapshot that they fetch from the control plane every 10 seconds, so the change takes effect within about that long:"
wait_until 60 is_code 403 "$TYPO~b1" "npm/$pkg" && refused=yes || refused=no
check "within 60 s, the edge refuses $TYPO (after ${waited}s)" test "$refused" = yes
say "What a developer sees, here from npm:"
install npm "$pkg" "$version" "$TYPO~$BUILD" || true
check "npm says the project is not registered, and how to register it" grep -q "airlockctl project create $TYPO" <<<"$install_output"
check "the registered project is still served (HTTP $(code_as "$PROJECT" "npm/$pkg"))" test "$(code_as "$PROJECT" "npm/$pkg")" = 200
say "Each edge keeps the last snapshot it verified on disk, so even an edge that restarts while the control plane is down applies the setting:"
show "${compose[@]}" stop cp
show "${compose[@]}" restart edge
wait_until 60 curl -fsS "$ADMIN/readyz" || true
check "a restarted edge, with no control plane, still refuses $TYPO (HTTP $(code_as "$TYPO" "npm/$pkg"))" test "$(code_as "$TYPO" "npm/$pkg")" = 403
show "${compose[@]}" start cp
wait_until 60 ctl status || true
show ctl settings set require-registered-project off

step "A project used from a new network"
say "Every fetch carries its source address. Until now every install came from CI containers, all on one network, so nothing is flagged:"
show ctl anomaly list
check "no anomalies yet" grep -q "No anomalies" <<<"$(ctl anomaly list)"
say "Now a download as $PROJECT from this machine, which reaches the edge through Docker's gateway: a different network. That is the kind of thing worth a look when identity is taken on trust:"
tarball=$(reqlog | grep "\"build\":\"$BUILD\"" | grep '"ecosystem":"npm"' | grep '"kind":"artifact"' | field path | head -n 1 || true)
code=$(code_as "$PROJECT" "${tarball#/}")
printf '   %s$ curl -u %s:x %s%s%s → %s\n' "$B" "$PROJECT" "$EDGE" "$tarball" "$X" "$code"
flagged() { grep -q "$PROJECT" <<<"$(ctl anomaly list)"; }
wait_until 60 flagged && seen=yes || seen=no
show ctl anomaly list
check "the control plane flagged $PROJECT's new network (fetch HTTP $code, flagged after ${waited}s)" test "$seen" = yes
note "A flag only: nothing is blocked. A network is a /24 (a /64 for IPv6)."

step "Retention"
say "The ledger keeps everything for now. Retention is a setting per tier, reported by status; nothing is deleted until the archive arrives in M9:"
show ctl status
check "status reports retention for every tier" grep -q "Retention *hot forever, archive forever, daily forever, builds forever, summary forever" <<<"$(ctl status)"

summary "M2"

say "The stack is still running, so you can try it yourself:"
say "  • fetch as any project and build, then ask who used the package:"
cmd "curl --cacert $CA -u my-project~my-build:x $EDGE/npm/$pkg"
cmd "bin/airlockctl package users ${PURLS[0]}"
say "  • (airlockctl needs these in your shell first:)"
cmd "export AIRLOCK_SERVER=$AIRLOCK_SERVER AIRLOCK_CA_FILE=$CA AIRLOCK_TOKEN=$AIRLOCK_TOKEN"
say "  • look at a project's builds:"
cmd "bin/airlockctl build list $PROJECT"
