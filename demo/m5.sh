#!/usr/bin/env bash
# M5 acceptance demo: builds and SBOMs. A CI job reports its build and
# declares its lockfile; Airlock reconciles what the build declared with
# what it fetched, exports each build's SBOM, and reports the build's
# vulnerabilities, including those of dependencies a warm client cache
# served without asking Airlock.
#
#   demo/m5.sh                 offline, on the fixture registry (what CI runs)
#   DEMO_PAUSE=1 demo/m5.sh    stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).
# M5 runs on the fixture registry whatever DEMO_UPSTREAM says: its fixture
# packages have a known advisory, which the vulnerability step relies on.

# shellcheck disable=SC2016 # The bash -c checks read their arguments as $1, $2…
cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
PROJECT=team-a/web-app
RUN1=run-101
RUN2=run-102
# The fixture registry's seeded advisory for airlock-fixture-hello 1.0.0.
ADVISORY=AIRLOCK-FIXTURE-NPM-1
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
# seconds. Returns CMD's last status.
wait_until() {
  local limit=$1 start
  shift
  start=$(date +%s)
  until "$@" >/dev/null 2>&1; do
    [[ $(($(date +%s) - start)) -ge $limit ]] && return 1
    sleep 0.5
  done
}

# component_props FILE PURL: the airlock:* properties of PURL's component
# in a CycloneDX file, one name=value per line.
component_props() {
  tr -d '\n ' <"$1" | grep -o "\"purl\":\"$2\"[^]]*]" | grep -o '"name":"airlock:[a-z-]*","value":"[^"]*"' |
    sed -E 's/"name":"([^"]*)","value":"([^"]*)"/\1=\2/'
}
# count FILE PATTERN: how many times PATTERN occurs in FILE.
count() { grep -o -- "$2" "$1" | wc -l | tr -d ' '; }

banner "Airlock M5: builds and SBOMs"
say "Since M2 Airlock has recorded every package each build fetched. M5 adds what the build says about itself. This demo shows that:"
say "  • a CI job reports its commit, branch and run, and declares its lockfile, with two lines: airlockctl ci begin and ci end"
say "  • Airlock reconciles the declared versions with those the build fetched; a dependency served from a warm client cache shows as declared but not fetched through Airlock"
say "  • each build gets an SBOM, CycloneDX 1.6 or SPDX 2.3, listing exactly what it fetched and declared, each version marked; a branch's SBOM is its newest build's"
say "  • a build's vulnerability report is the project's, restricted to the build's components, plus the declared ones that Airlock never saw"
say "  • lockfiles of all five ecosystems are read; a manifest is refused with the reason"
say "  • a lockfile declared while the control plane is down arrives when it is back"

step "Start the stack from nothing"
show make reset UPSTREAM=fixtures
show make up UPSTREAM=fixtures
show make build

step "A CI job runs twice on one runner"
say "The job (demo/m5/ci-job.sh) runs in a container with real npm. Each run does what deploy/examples/forgejo-actions/build.yaml does: airlockctl ci env, ci begin, the build, ci end package-lock.json. The runner keeps its npm cache between runs, as many do."
say "Run $RUN1 installs airlock-fixture-hello. Run $RUN2 adds airlock-fixture-unseen; npm takes hello from its cache, so Airlock never sees it fetched in $RUN2."
show sed -n '/^job "\$RUN1"/,$p' demo/m5/ci-job.sh
job=$("${compose[@]}" run --rm --no-deps -v "$PWD/demo/m5:/demo:ro" -e PROJECT="$PROJECT" -e RUN1="$RUN1" -e RUN2="$RUN2" \
  --entrypoint sh client-npm /demo/ci-job.sh 2>&1) && job_ok=yes || job_ok=no
grep -v -E '^ *Container |level=warning|^$' <<<"$job" | _dim
check "both runs succeeded" test "$job_ok" = yes
check "ci end declared 1 component in $RUN1 and 2 in $RUN2" \
  test "$(grep -c -E 'declared package-lock.json: (1 npm component|2 npm components)$' <<<"$job")" = 2

reconciled() { ctl build show "$PROJECT~$1" | grep -q "^Declared"; }
# Usage and declared files reach the ledger separately (both through the
# edge's spool), so wait for each: the fetch as well as the lockfile.
fetched_one() { ctl build show "$PROJECT~$1" | grep "^Fetched  1 version" >/dev/null; }
wait_until 30 reconciled "$RUN1" || true
wait_until 30 reconciled "$RUN2" || true
wait_until 30 fetched_one "$RUN1" || true
wait_until 30 fetched_one "$RUN2" || true

step "Run $RUN1: everything it declared, it fetched"
show ctl build show "$PROJECT~$RUN1"
b1=$(ctl build show "$PROJECT~$RUN1")
check "it shows the commit, branch and run" grep -q "Commit   1111111" <<<"$b1"
check "and the declared package-lock.json" grep -q "^Declared package-lock.json (npm" <<<"$b1"
check "airlock-fixture-hello 1.0.0: fetched, declared" grep -q "airlock-fixture-hello *1.0.0 *fetched, declared" <<<"$b1"
check "nothing declared and not fetched" bash -c '! grep -q "not fetched" <<<"$1"' _ "$b1"

step "Run $RUN2: a dependency from a warm cache"
show ctl build show "$PROJECT~$RUN2"
b2=$(ctl build show "$PROJECT~$RUN2")
check "Airlock saw $RUN2 fetch one version" grep -q "^Fetched  1 version" <<<"$b2"
check "airlock-fixture-unseen 1.0.0: fetched, declared" grep -q "airlock-fixture-unseen *1.0.0 *fetched, declared" <<<"$b2"
check "airlock-fixture-hello 1.0.0: declared, not fetched through Airlock (npm's cache served it)" \
  grep -q "airlock-fixture-hello *1.0.0 *declared, not fetched through Airlock" <<<"$b2"
check "it says what that can mean" grep -q "served from a client cache, or fetched around Airlock" <<<"$b2"

step "Each build's SBOM"
say "airlockctl sbom build exports a build's SBOM. Each component carries airlock:observed (fetched through Airlock), airlock:declared, and the policy decision:"
show ctl sbom build "$PROJECT~$RUN1" --out "$WORK/run1.cdx.json"
show ctl sbom build "$PROJECT~$RUN2" --out "$WORK/run2.cdx.json"
show ctl sbom build "$PROJECT~$RUN2" --format spdx --out "$WORK/run2.spdx.json"
say "The CycloneDX properties of hello in $RUN2's SBOM:"
component_props "$WORK/run2.cdx.json" "pkg:npm/airlock-fixture-hello@1.0.0" | _dim
check "$RUN1's SBOM (CycloneDX 1.6) lists exactly 1 component" \
  bash -c '[[ $(grep -c "\"specVersion\": *\"1.6\"" "$1") -ge 1 && $(grep -o "\"purl\": *\"pkg:" "$1" | wc -l) -eq 1 ]]' _ "$WORK/run1.cdx.json"
check "$RUN2's SBOM lists exactly 2 components" test "$(count "$WORK/run2.cdx.json" '"purl": *"pkg:')" = 2
check "hello is marked declared, not observed" \
  bash -c 'grep -q "airlock:observed=false" <<<"$1" && grep -q "airlock:declared=true" <<<"$1"' _ "$(component_props "$WORK/run2.cdx.json" "pkg:npm/airlock-fixture-hello@1.0.0")"
check "unseen is marked observed and declared" \
  bash -c 'grep -q "airlock:observed=true" <<<"$1" && grep -q "airlock:declared=true" <<<"$1"' _ "$(component_props "$WORK/run2.cdx.json" "pkg:npm/airlock-fixture-unseen@1.0.0")"
check "the SPDX 2.3 export has the same 2 packages" \
  bash -c 'grep -q "SPDX-2.3" "$1" && [[ $(grep -o "pkg:npm/airlock-fixture-[a-z]*@1.0.0" "$1" | sort -u | wc -l) -eq 2 ]]' _ "$WORK/run2.spdx.json"
say "A project's SBOM covers what it fetched over some days, or, with --branch, its newest build on a branch (the one ci begin reported last): what main is built from now."
show ctl sbom project "$PROJECT" --branch main --out "$WORK/main.cdx.json"
check "the SBOM of main is $RUN2's: version $RUN2, the same 2 components" \
  bash -c 'grep -q "\"version\": *\"$2\"" "$1" && [[ $(grep -o "\"purl\": *\"pkg:" "$1" | wc -l) -eq 2 ]]' _ "$WORK/main.cdx.json" "$RUN2"

step "Each build's vulnerabilities"
UNSEEN_ADVISORY=AIRLOCK-DEMO-UNSEEN-$(date +%s)
say "The fixture registry's advisory $ADVISORY affects airlock-fixture-hello 1.0.0. The demo publishes $UNSEEN_ADVISORY for airlock-fixture-unseen 1.0.0, which only $RUN2 used. The project's report, then each build's:"
"${compose[@]}" exec -T fixtureregistry wget -q -O - --header "Content-Type: application/json" --post-data \
  '{"id":"'"$UNSEEN_ADVISORY"'","summary":"Demo: a bug in unseen","affected":[{"package":{"ecosystem":"npm","name":"airlock-fixture-unseen"},"versions":["1.0.0"]}]}' \
  http://127.0.0.1:8081/osv/-/advisories >/dev/null
has_findings() { ctl vulns --project "$PROJECT" | grep -q "$ADVISORY" && ctl vulns --project "$PROJECT" | grep -q "$UNSEEN_ADVISORY"; }
wait_until 90 has_findings || true
show ctl vulns --project "$PROJECT"
show ctl vulns --build "$PROJECT~$RUN1"
show ctl vulns --build "$PROJECT~$RUN2"
findings() { ctl vulns "$@" -o csv | tail -n +2 | sort; }
project_findings=$(findings --project "$PROJECT")
run1_findings=$(findings --build "$PROJECT~$RUN1")
check "the project's report has both advisories" bash -c 'grep -q "$2" <<<"$1" && grep -q "$3" <<<"$1"' _ "$project_findings" "$ADVISORY" "$UNSEEN_ADVISORY"
check "$RUN1's report is the project's restricted to $RUN1's one component, hello 1.0.0: $ADVISORY only" \
  bash -c '[[ -n $1 && $1 == "$2" ]]' _ "$run1_findings" "$(grep "pkg:npm/airlock-fixture-hello,1.0.0," <<<"$project_findings")"
run2=$(ctl vulns --build "$PROJECT~$RUN2")
check "$RUN2's report has both: $UNSEEN_ADVISORY, and $ADVISORY for the hello its runner's cache served" \
  bash -c 'grep -q "$2" <<<"$1" && grep -q "$3" <<<"$1"' _ "$run2" "$ADVISORY" "$UNSEEN_ADVISORY"

step "Lockfiles of all five ecosystems"
say "ci end reads package-lock.json, pnpm-lock.yaml, yarn.lock, go.sum, Cargo.lock, poetry.lock, uv.lock, pinned requirements.txt, Gemfile.lock, and CycloneDX or SPDX SBOMs. A third run declares one of each other ecosystem (demo/m5/lockfiles), fetching nothing:"
RUN3=run-103
ends=$(cd demo/m5/lockfiles && ../../../bin/airlockctl ci end --url "$EDGE" --ca-file "../../../$CA" --project "$PROJECT" --build "$RUN3" \
  go.sum Cargo.lock requirements.txt Gemfile.lock 2>&1) || true
_dim <<<"$ends"
check "each of the four declared 1 component" test "$(grep -c 'declared .*: 1 [a-z]* component$' <<<"$ends")" = 4
wait_until 30 reconciled "$RUN3" || true
b3=$(ctl build show "$PROJECT~$RUN3")
check "$RUN3 shows Go, Cargo, PyPI and RubyGems versions as declared, not fetched" \
  test "$(grep -c -E "pkg:(golang|cargo|pypi|gem)/.* declared, not fetched" <<<"$b3")" = 4
say "A manifest states version ranges, not versions, so it is refused:"
refused=$(cd demo/m5/lockfiles && ../../../bin/airlockctl ci end --url "$EDGE" --ca-file "../../../$CA" --project "$PROJECT" --build "$RUN3" package.json 2>&1) && r=0 || r=$?
_dim <<<"$refused"
check "ci end package.json fails, saying to upload the lockfile" bash -c '[[ $1 -ne 0 ]] && grep -q "upload its lockfile" <<<"$2"' _ "$r" "$refused"

step "The control plane goes down"
say "Declared files go through the edge's spool, like usage: a CI job never waits on the control plane. With it stopped, run-104 declares its lockfile:"
show "${compose[@]}" stop cp
RUN4=run-104
down=$(cd demo/m5/lockfiles && ../../../bin/airlockctl ci end --url "$EDGE" --ca-file "../../../$CA" --project "$PROJECT" --build "$RUN4" Cargo.lock 2>&1) && r=0 || r=$?
_dim <<<"$down"
check "ci end succeeded with the control plane down" test "$r" = 0
show "${compose[@]}" start cp
wait_until 60 ctl status || true
wait_until 60 reconciled "$RUN4" && arrived=yes || arrived=no
check "once it is back, $RUN4's Cargo.lock is there" test "$arrived" = yes
show ctl build show "$PROJECT~$RUN4"

summary "M5"

say "The stack is still running, so you can try it yourself:"
cmd "export AIRLOCK_SERVER=$AIRLOCK_SERVER AIRLOCK_CA_FILE=$CA AIRLOCK_TOKEN=$AIRLOCK_TOKEN"
cmd "bin/airlockctl build show $PROJECT~$RUN2"
cmd "bin/airlockctl sbom build $PROJECT~$RUN2 --format spdx"
cmd "bin/airlockctl vulns --build $PROJECT~$RUN2"
cmd "bin/airlockctl sbom project $PROJECT"
