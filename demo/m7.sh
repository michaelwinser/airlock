#!/usr/bin/env bash
# M7 acceptance demo: third-party integrations. Dependency-Track receives
# build SBOMs and contributes findings and analyses; an artifact scanner
# blocks a malicious first fetch, with its evidence in airlockctl why; and
# a policy that requires a scan has cached artifacts scanned again, denying
# one the scanner now refuses.
#
#   demo/m7.sh                 offline, on the fixture registry (what CI runs)
#   DEMO_PAUSE=1 demo/m7.sh    stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).
# M7 runs on the fixture registry whatever DEMO_UPSTREAM says: its
# Dependency-Track and scanner are the fixture registry's.

# shellcheck disable=SC2016 # The bash -c checks read their arguments as $1, $2…
cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
PROJECT=team-a/checkout
BUILD=build-$(date +%H%M%S)
PKG=airlock-fixture-hello
MAL=airlock-fixture-mal-$(date +%H%M%S) # the scanner refuses *-mal-*
VULN=DT-DEMO-$(date +%H%M%S)
RESCAN_LIMIT=180 # valid_for is 1m; the rescan and denial follow within seconds
FIXTURE_PACKAGES=()
PUBLIC_PACKAGES=()
DEMO_UPSTREAM=fixtures
# ──────────────────────────────────────────────────────────────────────────

source demo/stack.sh
stack_init
export AIRLOCK_SERVER=https://localhost:8444 AIRLOCK_CA_FILE=$CA
export AIRLOCK_TOKEN=${AIRLOCK_ADMIN_TOKEN:-dev-admin-token-0123456789abcdef}
ctl() { bin/airlockctl "$@"; }
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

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

# fetch PATH: GET it through the edge as the demo's build; sets $code and
# $body (its first 2000 bytes, as text).
fetch() {
  code=$(curl -sS --cacert "$CA" -H "Authorization: Bearer $PROJECT~$BUILD" -o "$WORK/body" -w '%{http_code}' "$EDGE$1") || code=000
  body=$(LC_ALL=C tr -d '\0' <"$WORK/body" | head -c 2000)
}
refused_for() { fetch "$1" && [[ "$code" == 403 ]] && grep -q -- "$2" <<<"$body"; }
tarball() { echo "/npm/$1/-/$1-$2.tgz"; }
# fixture PATH [BODY]: GET, or POST BODY to, the fixture registry.
fixture() {
  if [[ $# -gt 1 ]]; then
    "${compose[@]}" exec -T fixtureregistry wget -q -O - --header "Content-Type: application/json" --post-data "$2" "http://127.0.0.1:8081$1"
  else
    "${compose[@]}" exec -T fixtureregistry wget -q -O - "http://127.0.0.1:8081$1"
  fi
}
# webhook TYPE TEXT: the fixture receiver got a TYPE webhook mentioning TEXT.
webhook() {
  make -s webhooks | awk '{ gsub(/\{"event":/, "\n{\"event\":"); print }' | grep "^{\"event\":\"$1\"" | grep -- "$2" >/dev/null
}

banner "Airlock M7: third-party integrations"
say "M7 connects Airlock to the tools around it, both ways. Nothing an integration says relaxes enforcement on its own. This demo shows:"
say "  • Dependency-Track: each finished build's SBOM is uploaded to it, and its findings and analysis decisions come back as Airlock findings and VEX statements"
say "  • an artifact scanner, called by admission on a first fetch, blocks a malicious package with its reason, and the verdict is evidence in airlockctl why"
say "  • a policy can require a scan: cached artifacts are scanned again as verdicts age, and one the scanner now refuses is denied"
note "The Dependency-Track and the scanner here are the fixture registry's fakes. A nightly job runs the connector against the real Dependency-Track 4.14, and the ClamAV adapter (airlock-clamav, make up CLAMAV=1) against real clamd."

step "Start the stack from nothing"
show make reset UPSTREAM=fixtures
show make up UPSTREAM=fixtures
show make build

step "A build's SBOM goes to Dependency-Track"
say "$PROJECT installs $PKG 1.0.0 with real npm, then its CI job ends (airlockctl ci end) on branch main:"
install npm "$PKG" 1.0.0 "$PROJECT~$BUILD" || true
check "npm installed $PKG 1.0.0 (got ${installed:-nothing})" test "$installed" = 1.0.0
in_ledger() { ctl build show "$PROJECT~$BUILD" | grep -q "$PKG"; }
wait_until 30 in_ledger || true
show bin/airlockctl ci end --url "$EDGE" --ca-file "$CA" --project "$PROJECT" --build "$BUILD" --branch main
say "The control plane uploads the build's CycloneDX SBOM to the Dependency-Track project of the same name, version main (dtrack.upload_delay later: 2s here, 1m by default):"
uploaded() { fixture /dtrack/_fixture/uploads | grep "\"project\":\"$PROJECT\",\"version\":\"main\".*pkg:npm/$PKG@1.0.0" >/dev/null; }
wait_until 60 uploaded || true
check "Dependency-Track has $PROJECT version main, with pkg:npm/$PKG@1.0.0 in its SBOM (${waited}s)" uploaded

step "A Dependency-Track finding appears in Airlock"
say "Dependency-Track finds $VULN in $PKG 1.0.0. Airlock pulls findings hourly (dtrack.pull_every; 10s here), or now:"
fixture /dtrack/_fixture/vulnerability "{\"vulnId\":\"$VULN\",\"severity\":\"HIGH\",\"purl\":\"pkg:npm/$PKG@1.0.0\",\"title\":\"Found by Dependency-Track\"}" >/dev/null
show ctl dtrack sync
found() { ctl vulns --source dtrack | grep -q "$VULN"; }
wait_until 60 found || true
show ctl vulns --source dtrack
check "airlockctl vulns --source dtrack lists $VULN on $PKG 1.0.0" bash -c 'grep -q "$1" <<<"$2" && grep -q "$3" <<<"$2"' _ "$VULN" "$(ctl vulns --source dtrack)" "$PKG"

step "Its analysis becomes a VEX statement"
say "The security team analyzes it in Dependency-Track: not affected, the code is not reachable. That comes back as a VEX statement of source dtrack; the finding resolves as not_affected, and reports hide not-affected findings unless asked:"
fixture /dtrack/_fixture/analysis "{\"project\":\"$PROJECT\",\"version\":\"main\",\"purl\":\"pkg:npm/$PKG@1.0.0\",\"vulnId\":\"$VULN\",\"state\":\"NOT_AFFECTED\",\"detail\":\"not reachable from our code\"}" >/dev/null
ctl dtrack sync >/dev/null
stated() { ctl vex list | grep -q "$VULN"; }
wait_until 60 stated || true
show ctl vex list
check "a VEX statement: $VULN not_affected, source dtrack" bash -c 'grep "$1" <<<"$2" | grep -q "not_affected" && grep "$1" <<<"$2" | grep -q dtrack' _ "$VULN" "$(ctl vex list)"
check "vulns --source dtrack no longer lists it" bash -c '! grep -q "$1" <<<"$2"' _ "$VULN" "$(ctl vulns --source dtrack)"
show ctl vulns --source dtrack --state all --not-affected
check "vulns --state all --not-affected shows it resolved (not_affected), with its statement" \
  bash -c 'grep "$1" <<<"$2" | grep -q "resolved (not_affected) (vex: not_affected)"' _ "$VULN" "$(ctl vulns --source dtrack --state all --not-affected)"

step "A scanner blocks a malicious first fetch"
say "The edge's admission calls the artifact scanners in admission.scanners on every first fetch (a cache miss), after its own decision. Here that is the fixture scanner, which refuses *-mal-* packages and the EICAR test file. The registry publishes $MAL, and a build asks for it:"
fixture /_fixture/publish "{\"ecosystem\":\"npm\",\"name\":\"$MAL\",\"version\":\"1.0.0\"}" >/dev/null
install npm "$MAL" 1.0.0 "$PROJECT~$BUILD" || true
check "npm did not install $MAL" test -z "$installed"
fetch "$(tarball "$MAL" 1.0.0)"
note "HTTP $code: $body"
check "refused with the scanner's reason" refused_for "$(tarball "$MAL" 1.0.0)" "scanner fixture-scanner refused pkg:npm/$MAL@1.0.0: Fixture.Malware FOUND"
check "and the next step: airlockctl why" grep -q "airlockctl why pkg:npm/$MAL@1.0.0" <<<"$body"
evidence() { ctl why "pkg:npm/$MAL@1.0.0" | grep -q "fixture-scanner  fail"; }
wait_until 30 evidence || true
show ctl why "pkg:npm/$MAL@1.0.0"
check "why shows the scanner's fail verdict and its finding" bash -c 'grep -q "fixture-scanner  fail .*Fixture.Malware FOUND" <<<"$1" && grep -q "critical Fixture.Malware" <<<"$1"' _ "$(ctl why "pkg:npm/$MAL@1.0.0")"
wait_until 30 webhook scan.verdict "pkg:npm/$MAL@1.0.0" || true
check "the webhook receiver got scan.verdict" webhook scan.verdict "pkg:npm/$MAL@1.0.0"
check "$PKG 1.0.0, installed earlier, has a pass verdict" grep -q "fixture-scanner  pass" <<<"$(ctl why "pkg:npm/$PKG@1.0.0")"

step "A policy requires a scan: cached artifacts are scanned again"
say "demo/m7/org.yaml requires $PKG to pass the fixture scanner, and a pass counts for one minute:"
show cat demo/m7/org.yaml
show ctl policy apply demo/m7/org.yaml
fetch "$(tarball "$PKG" 1.0.0)"
check "with its fresh pass, $PKG 1.0.0 is still served from cache (HTTP $code)" test "$code" = 200
say "The scanner's signatures are updated: from now on it refuses $PKG (the fixture scanner's /scan/flag). $PKG 1.0.0 is cached, so no fetch reaches admission again. Once its pass is a minute old, the control plane asks edges to scan it again (snapshot scans.requested); the edge fetches it from the engine's cache, hands it to the scanner, and ships the verdict:"
fixture "/scan/flag?name=$PKG" "" >/dev/null
flagged_at=$(date +%s)
wait_until "$RESCAN_LIMIT" refused_for "$(tarball "$PKG" 1.0.0)" "scan:fixture-scanner" || true
took=$(($(date +%s) - flagged_at))
note "HTTP $code: $body"
check "the cached $PKG 1.0.0 is refused, ${took}s later, by rule org/scanned (scan:fixture-scanner)" refused_for "$(tarball "$PKG" 1.0.0)" "rule org/scanned (scan:fixture-scanner)"
show ctl why "pkg:npm/$PKG@1.0.0"
why_pkg=$(ctl why "pkg:npm/$PKG@1.0.0")
check "why: denied, with the rescan's fail on top of the first fetch's pass, caused by a scan verdict" \
  bash -c 'grep -q "DENIED" <<<"$1" && grep -q "(scan verdict)" <<<"$1" && grep -A2 "^AT " <<<"$1" | grep -q "fixture-scanner  fail"' _ "$why_pkg"
rescanned() { "${compose[@]}" logs edge 2>/dev/null | grep '"msg":"rescanned"' | grep "pkg:npm/$PKG@1.0.0" >/dev/null; }
check "the edge's log shows the rescan" rescanned

summary "M7"

say "The stack is still running, so you can try it yourself:"
cmd "export AIRLOCK_SERVER=$AIRLOCK_SERVER AIRLOCK_CA_FILE=$CA AIRLOCK_TOKEN=$AIRLOCK_TOKEN"
cmd "bin/airlockctl vulns --source dtrack --not-affected"
cmd "bin/airlockctl vex add <advisory> pkg:npm/$PKG --status not_affected --justification code_not_reachable --as you"
cmd "bin/airlockctl why pkg:npm/$MAL@1.0.0"
cmd "make webhooks"
