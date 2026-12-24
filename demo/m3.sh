#!/usr/bin/env bash
# M3 acceptance demo: Airlock knows which of the packages you used are
# vulnerable, and says so when that changes.
#
#   demo/m3.sh                         real registries and real OSV data
#   DEMO_UPSTREAM=fixtures demo/m3.sh  offline, synthetic packages and advisories (what CI runs)
#   DEMO_PAUSE=1 demo/m3.sh            stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).
# With real registries the first OSV sync downloads about 290 MB.

cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
PROJECT=team-a/payments-api
BUILD=build-$(date +%H%M%S)
# One line per ecosystem: client | package | version | the package (as a
# package URL) a published advisory affects: itself, or a dependency.
PUBLIC_PACKAGES=(
  "npm    | lodash       | 4.17.20 | pkg:npm/lodash"
  "pypi   | requests     | 2.19.1  | pkg:pypi/requests"
  "golang | rsc.io/quote | v1.5.2  | pkg:golang/golang.org/x/text"
  "cargo  | smallvec     | 1.6.0   | pkg:cargo/smallvec"
  "gem    | rack         | 2.2.3   | pkg:gem/rack"
)
# The fixture OSV export has an advisory for each fixture package's 1.0.0
# (fixed in 1.1.0).
FIXTURE_PACKAGES=(
  "npm    | airlock-fixture-hello       | 1.0.0  | pkg:npm/airlock-fixture-hello"
  "pypi   | airlock-fixture-hello       | 1.0.0  | pkg:pypi/airlock-fixture-hello"
  "golang | fixtures.airlock.test/hello | v1.0.0 | pkg:golang/fixtures.airlock.test/hello"
  "cargo  | airlock-fixture-hello       | 1.0.0  | pkg:cargo/airlock-fixture-hello"
  "gem    | airlock-fixture-hello       | 1.0.0  | pkg:gem/airlock-fixture-hello"
)
DEMO_UPSTREAM=${DEMO_UPSTREAM:-public}
# The advisory the demo publishes in the fixture OSV export, and the
# fixture sync interval it must arrive within (plus matching and delivery).
ADVISORY=AIRLOCK-DEMO-$(date +%s)
# A second advisory of the same vulnerability (another database's), and
# the CVE both name.
TWIN=AIRLOCK-DEMO-TWIN-$(date +%s)
CVE="CVE-2026-99999"
SYNC_CYCLE=25
# ──────────────────────────────────────────────────────────────────────────

source demo/stack.sh
stack_init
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

# vuln_line LINE: set $client, $pkg, $version and $affected from a settings line.
vuln_line() {
  IFS='|' read -r client pkg version affected <<<"$1"
  client=$(trim "$client") pkg=$(trim "$pkg") version=$(trim "$version") affected=$(trim "$affected")
}

feeds_synced() {
  local out
  out=$(ctl status) || return 1
  grep -q "^Advisories" <<<"$out" && ! grep -q -E "not synced yet|FAILED" <<<"$out"
}
# lists PURL [FLAGS...]: vulns --project PROJECT (with FLAGS) lists PURL.
lists() {
  local purl=$1
  shift
  ctl vulns --project "$PROJECT" -o csv "$@" | grep ",$purl," >/dev/null
}
# webhooks: one line per webhook the fixture receiver got: TYPE ADVISORY STATE.
webhooks() {
  local line
  make -s webhooks | awk '{ gsub(/\{"event":/, "\n{\"event\":"); print }' | grep '"event"' |
    while IFS= read -r line; do
      printf '%s %s %s\n' "$(json_get '"event":"' <<<"$line")" \
        "$(json_get '"advisory":\{[^}]*"id":"' <<<"$line")" "$(json_get '"state":"' <<<"$line")"
    done
}
# json_get PREFIX: the string after the regular expression PREFIX.
json_get() { sed -n -E "s/.*$1([^\"]*)\".*/\1/p"; }
not_lists() { ! lists "$@"; }
# (grep reads everything: with pipefail, grep -q stopping early fails the writer.)
webhook_sent() { webhooks | grep "^$1 $2 " >/dev/null; }
# twin_joined: the critical finding lists $TWIN as another of its IDs.
twin_joined() { ctl vulns --project "$PROJECT" --severity critical -o csv | grep "$TWIN" >/dev/null; }
# sent TYPE: how many TYPE webhooks the receiver got for either demo advisory.
sent() { webhooks | grep -c "^$1 AIRLOCK-DEMO-" || true; }
publish() {
  "${compose[@]}" exec -T fixtureregistry wget -q -O - --header "Content-Type: application/json" \
    --post-data "$1" http://127.0.0.1:8081/osv/-/advisories >/dev/null
}

banner "Airlock M3: which packages you use are vulnerable"
say "M3 adds vulnerability reporting. The control plane keeps a copy of the OSV vulnerability database (osv.dev) for all five ecosystems, and matches every advisory against every package version that any build fetched. This demo shows that:"
say "  • the advisories sync for all five ecosystems, and status shows how fresh each feed is"
say "  • after builds install vulnerable versions, airlockctl vulns lists them for the project, a build, or the whole org, with the version that fixes each"
say "  • for any advisory, you can see which projects used an affected version"
say "  • a newly published advisory becomes a finding, and a webhook, within one sync cycle"
say "  • a vulnerability that several databases report is one finding, found by any of its IDs, such as its CVE"
say "  • when an advisory is withdrawn, its finding is resolved, and a webhook says so"
note "M3 reports only. Blocking vulnerable versions is policy, which arrives in M4."

step "Start the stack from nothing"
show make reset UPSTREAM="$DEMO_UPSTREAM"
show make up UPSTREAM="$DEMO_UPSTREAM"
show make build
if [[ "$DEMO_UPSTREAM" == public ]]; then
  say "The first sync downloads OSV's whole export for each ecosystem (about 290 MB, then only what changed every 15 minutes). Waiting for it:"
else
  say "The fixtures stack serves its own small OSV export, synced every 10 seconds. Waiting for the first sync:"
fi
wait_until 900 feeds_synced && synced=yes || synced=no
show ctl status
check "every feed synced, with no errors (after ${waited}s)" test "$synced" = yes
advisories=$(ctl status | sed -n -E 's/^Advisories *([0-9]+).*/\1/p')
check "the control plane holds ${advisories:-no} advisories" test "${advisories:-0}" -gt 0

step "CI builds install vulnerable versions"
say "One build of $PROJECT installs a version of a package with a known advisory, in each ecosystem:"
AFFECTED=()
i=0
for line in "${PACKAGES[@]}"; do
  vuln_line "$line"
  install "$client" "$pkg" "$version" "$PROJECT~$BUILD" || true
  check "$(client_name "$client") installed $pkg $version (got ${installed:-nothing})" test "$installed" = "$version"
  AFFECTED[i]=$affected
  i=$((i + 1))
done

step "What is vulnerable in $PROJECT?"
say "Matching runs when the catalog sees a new version, so findings appear within seconds of an install. Most severe first, with the version that fixes each:"
wait_until 60 lists "${AFFECTED[${#AFFECTED[@]}-1]}" || true
show ctl vulns --project "$PROJECT"
for p in "${AFFECTED[@]}"; do
  check "vulns --project lists $p" lists "$p"
done
if [[ "$DEMO_UPSTREAM" == public ]]; then
  note "golang.org/x/text was not asked for: rsc.io/quote depends on it. Findings cover everything a build fetched."
fi
say "The same for one build, only high and critical, and as CSV for a spreadsheet:"
show ctl vulns --build "$PROJECT~$BUILD" --severity high -o csv
check "the build's high-or-worse findings include ${AFFECTED[0]}" grep -q ",${AFFECTED[0]}," <<<"$(ctl vulns --build "$PROJECT~$BUILD" --severity high -o csv)"
first=$(ctl vulns --project "$PROJECT" -o csv | sed -n '2p' | cut -d, -f2)
say "And the question the other way round: who is affected by $first?"
show ctl advisory affected "$first"
check "advisory affected $first lists $PROJECT" grep -q "^$PROJECT " <<<"$(ctl advisory affected "$first")"
if [[ "$DEMO_UPSTREAM" == public ]]; then
  say "OSV often has one vulnerability under several IDs. The smallvec bug is RUSTSEC-2021-0003 in the Rust database and GHSA-43w2-9j62-hq99 in GitHub's, and both name CVE-2021-25900. Airlock shows it once, and finds it by any of its IDs:"
  show ctl advisory affected CVE-2021-25900
  check "advisory affected CVE-2021-25900 lists $PROJECT" grep -q "^$PROJECT " <<<"$(ctl advisory affected CVE-2021-25900)"
  rows=$(ctl vulns --project "$PROJECT" -o csv | grep -c "CVE-2021-25900" || true)
  check "vulns --project lists CVE-2021-25900 once (got $rows)" test "$rows" = 1
  out=$(ctl vulns --project "$PROJECT" -o json)
  untitled=$({ grep -o '"summary":""' <<<"$out" || true; } | wc -l | tr -d ' ')
  check "every finding has a summary, from another advisory of the same vulnerability or the description where its own has none (blank: $untitled)" test "$untitled" = 0
fi

if [[ "$DEMO_UPSTREAM" == public ]]; then
  step "Switch to fixtures for an advisory the demo controls"
  say "Next the demo publishes an advisory and then withdraws it. It cannot do that to the real OSV database, so it restarts the stack on the fixture registry, which has its own OSV export and a webhook receiver:"
  show make reset UPSTREAM=fixtures
  show make up UPSTREAM=fixtures
  compose+=(-f deploy/compose/compose.fixtures.yaml)
  wait_until 120 feeds_synced || true
  vuln_line "${FIXTURE_PACKAGES[0]}"
  install "$client" "$pkg" "$version" "$PROJECT~$BUILD" || true
  check "$(client_name "$client") installed $pkg $version (got ${installed:-nothing})" test "$installed" = "$version"
  wait_until 60 lists "$affected" || true
fi
vuln_line "${FIXTURE_PACKAGES[0]}"

step "A new advisory: a finding and a webhook"
say "The fixtures stack sends webhooks to a receiver in the fixture registry (make webhooks prints what it got). The findings above were each sent as finding.created:"
wait_until 30 webhook_sent finding.created AIRLOCK-FIXTURE-NPM-1 && sent=yes || sent=no
show make -s webhooks
check "the receiver got finding.created for $pkg $version (after ${waited}s)" test "$sent" = yes
say "Now a new, critical vulnerability is published for $pkg before 1.1.0, as $CVE, by two databases: as $ADVISORY and as $TWIN. The control plane reads what changed every 10 seconds:"
record='{"id":"%s","summary":"Demo: remote code execution in '$pkg' before 1.1.0","aliases":["'$CVE'"],
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
"affected":[{"package":{"ecosystem":"npm","name":"'$pkg'"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]%s}'
# shellcheck disable=SC2059 # The record is the format.
publish "$(printf "$record" "$ADVISORY" "")"
# shellcheck disable=SC2059
publish "$(printf "$record" "$TWIN" "")"
arrived() { lists "$affected" --severity critical && webhook_sent finding.created "$ADVISORY" && twin_joined; }
wait_until "$SYNC_CYCLE" arrived && got=yes || got=no
show ctl vulns --project "$PROJECT" --severity critical
check "within one sync cycle, vulns --project lists it as critical (after ${waited}s)" lists "$affected" --severity critical
check "and the webhook receiver got finding.created for $ADVISORY (after ${waited}s, limit ${SYNC_CYCLE}s)" test "$got" = yes
critical=$(ctl vulns --project "$PROJECT" --severity critical -o csv)
check "two advisories, one finding: $affected is listed once" test "$(grep -c ",$affected," <<<"$critical")" = 1
check "and it is also known as $TWIN" twin_joined
check "and one finding.created webhook for the two, not two (got $(sent finding.created))" test "$(sent finding.created)" = 1
say "It can be looked up by the CVE, or by either advisory:"
show ctl advisory affected "$CVE"
check "advisory affected $CVE lists $PROJECT" grep -q "^$PROJECT " <<<"$(ctl advisory affected "$CVE")"

step "The advisory is withdrawn: the finding resolves"
say "Advisories are sometimes withdrawn, for example when the report was wrong. Both databases withdraw it:"
withdrawn=',"withdrawn":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"'
# shellcheck disable=SC2059
publish "$(printf "$record" "$ADVISORY" "$withdrawn")"
# shellcheck disable=SC2059
publish "$(printf "$record" "$TWIN" "$withdrawn")"
resolved() { not_lists "$affected" --severity critical && webhook_sent finding.resolved "$ADVISORY"; }
wait_until "$SYNC_CYCLE" resolved && gone=yes || gone=no
show ctl vulns --project "$PROJECT" --state all
check "within one sync cycle, the finding is no longer open (after ${waited}s)" not_lists "$affected" --severity critical
check "it is listed as resolved because it was withdrawn" grep -q "$ADVISORY.*resolved (withdrawn)" <<<"$(ctl vulns --project "$PROJECT" --state all)"
check "and the webhook receiver got finding.resolved for $ADVISORY" test "$gone" = yes
check "once, though two advisories were withdrawn (got $(sent finding.resolved))" test "$(sent finding.resolved)" = 1
say "Every webhook the receiver got, as type, advisory and the finding's state:"
webhooks | _dim

summary "M3"

say "The stack is still running, so you can try it yourself:"
cmd "export AIRLOCK_SERVER=$AIRLOCK_SERVER AIRLOCK_CA_FILE=$CA AIRLOCK_TOKEN=$AIRLOCK_TOKEN"
cmd "bin/airlockctl vulns                       # the whole org"
cmd "bin/airlockctl vulns --project $PROJECT -o json"
cmd "bin/airlockctl advisory affected AIRLOCK-FIXTURE-NPM-1"
cmd "bin/airlockctl advisory affected $CVE      # by any ID, such as a CVE"
cmd "make webhooks                              # what the webhook receiver got"
