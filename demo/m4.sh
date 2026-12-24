#!/usr/bin/env bash
# M4 acceptance demo: org-wide policy. A malicious release is refused in
# every ecosystem within a minute, clients fall back to the version before
# it, every refusal can be explained, and the edge keeps its promise while
# the control plane is down.
#
#   demo/m4.sh                 offline, on the fixture registry (what CI runs)
#   DEMO_PAUSE=1 demo/m4.sh    stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).
# M4 runs on the fixture registry whatever DEMO_UPSTREAM says: it publishes
# a malicious-package advisory and withdraws it again, which it cannot do
# to the real OSV database.

cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
PROJECT=team-a/payments-api
BUILD=build-$(date +%H%M%S)
# One line per ecosystem: client | package | the newer version (one day
# old) | the version before it (a year old) | OSV's name for the ecosystem.
FIXTURE_PACKAGES=(
  "npm    | airlock-fixture-hello       | 1.1.0  | 1.0.0  | npm"
  "pypi   | airlock-fixture-hello       | 1.1.0  | 1.0.0  | PyPI"
  "golang | fixtures.airlock.test/hello | v1.1.0 | v1.0.0 | Go"
  "cargo  | airlock-fixture-hello       | 1.1.0  | 1.0.0  | crates.io"
  "gem    | airlock-fixture-hello       | 1.1.0  | 1.0.0  | RubyGems"
)
PUBLIC_PACKAGES=("${FIXTURE_PACKAGES[@]}")
DEMO_UPSTREAM=fixtures
# The malicious-package advisory the demo publishes, and ROADMAP M4's
# limit for it to take effect.
MALWARE=MAL-DEMO-$(date +%s)
LIMIT=60
# The fixtures stack's snapshot.stale_after (compose.fixtures.yaml).
STALE_AFTER=20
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

# pkg_line LINE: set $client, $pkg, $newer, $older and $osv from a settings line.
pkg_line() {
  IFS='|' read -r client pkg newer older osv <<<"$1"
  client=$(trim "$client") pkg=$(trim "$pkg") newer=$(trim "$newer") older=$(trim "$older") osv=$(trim "$osv")
}

# download CLIENT PKG VERSION: the edge path of a fixture version's file.
download() {
  case "$1" in
    npm) echo "/npm/$2/-/$2-$3.tgz" ;;
    pypi) curl -fsS --cacert "$CA" -H "Authorization: Bearer $PROJECT~$BUILD" "$EDGE/pypi/simple/$2/" |
      sed -n -E "s#.*href=\"https?://[^/\"]+(/pypi/packages/[^\"\#]*-$3-[^\"\#]*).*#\1#p" | head -1 ;;
    golang) echo "/go/$2/@v/$3.zip" ;;
    cargo) echo "/cargo/crates/$2/$3/download" ;;
    gem) echo "/gem/gems/$2-$3.gem" ;;
  esac
}

# fetch PATH: GET it through the edge as the demo's build; sets $code and
# $body (its first 2000 bytes, as text).
fetch() {
  code=$(curl -sS --cacert "$CA" -H "Authorization: Bearer $PROJECT~$BUILD" -o "$WORK/body" -w '%{http_code}' "$EDGE$1") || code=000
  body=$(LC_ALL=C tr -d '\0' <"$WORK/body" | head -c 2000)
}
served() { fetch "$1" && [[ "$code" == 200 ]]; }
refused_for() { fetch "$1" && [[ "$code" == 403 ]] && grep -q -- "$2" <<<"$body"; }

publish() {
  "${compose[@]}" exec -T fixtureregistry wget -q -O - --header "Content-Type: application/json" \
    --post-data "$1" http://127.0.0.1:8081/osv/-/advisories >/dev/null
}
# advisory ID VERSIONS-FIELD [EXTRA]: an OSV record naming each fixture's
# newer version.
malware_record() {
  local affected="" line
  for line in "${PACKAGES[@]}"; do
    pkg_line "$line"
    affected+="${affected:+,}{\"package\":{\"ecosystem\":\"$osv\",\"name\":\"$pkg\"},\"versions\":[\"$newer\"]}"
  done
  printf '{"id":"%s","summary":"Demo: malicious code in the %s releases","affected":[%s]%s}' "$MALWARE" "1.1.0" "$affected" "${1:-}"
}

banner "Airlock M4: org-wide policy"
say "M4 adds policy. An organization writes rules, such as \"no known malicious package\", and every edge enforces them on every fetch, for every project, within a minute of a change. This demo shows that:"
say "  • with no policy, nothing changes: Airlock behaves as it did before M4"
say "  • a dry run shows what a policy would refuse, and which projects that would affect, before it is applied"
say "  • after a malicious-package advisory (OSV MAL-) is published, its versions are refused in all five ecosystems within ${LIMIT}s, with a 403 that names the advisory and the decision"
say "  • npm, pip and cargo then resolve to the version before it"
say "  • airlockctl why explains any refusal; a monitor rule never blocks, but why shows what it would have done"
say "  • withdrawing the advisory restores access"
say "  • an age rule (cooldown) hides versions younger than its age"
say "  • with the control plane down, cached versions keep working, and the policy's fail mode decides new ones"
note "The demo runs on the fixture registry: it publishes a malicious-package advisory, which it cannot do to the real OSV database."

step "Start the stack from nothing"
show make reset UPSTREAM=fixtures
show make up UPSTREAM=fixtures
show make build
show ctl policy list
check "no policy is in force" grep -q "no policies" <<<"$(ctl policy list)"

step "Builds install the newer versions"
say "With no policy, Airlock admits everything, as before M4. One build of $PROJECT installs each fixture package's newer version, released yesterday:"
for line in "${PACKAGES[@]}"; do
  pkg_line "$line"
  install "$client" "$pkg" "$newer" "$PROJECT~$BUILD" || true
  check "$(client_name "$client") installed $pkg $newer (got ${installed:-nothing})" test "$installed" = "$newer"
done

# Each newer version's download path, read now: PyPI's comes from its
# index, which leaves a denied version out.
NEWER_PATHS=()
i=0
for line in "${PACKAGES[@]}"; do
  pkg_line "$line"
  NEWER_PATHS[i]=$(download "$client" "$pkg" "$newer")
  i=$((i + 1))
done

step "A malicious release is reported"
say "OSV publishes malicious-package reports as MAL- advisories. The demo publishes $MALWARE, naming the newer version of all five packages:"
publish "$(malware_record)"
synced() { ctl advisory affected "$MALWARE" | grep -q "^$PROJECT "; }
wait_until 60 synced || true
show ctl advisory affected "$MALWARE"
check "the control plane has $MALWARE and knows $PROJECT used an affected version" synced
npm_newer=${NEWER_PATHS[0]}
check "with no policy, it is still served ($npm_newer: HTTP $(fetch "$npm_newer"; echo "$code"))" served "$npm_newer"

step "See what a policy would do, before applying it"
say "The organization's policy, a YAML file (demo/m4/org.yaml; deploy/examples/policy/starter.yaml is the one to start from). Rules are CEL expressions over the facts Airlock knows about a version, such as its advisories. A rule is enforce or monitor; monitor records what it would do without refusing anything:"
show cat demo/m4/org.yaml
show ctl policy dry-run demo/m4/org.yaml
dry=$(ctl policy dry-run demo/m4/org.yaml)
check "the dry run says the policy would deny all five newer versions" grep -q "would change 5 of" <<<"$dry"
check "and that $PROJECT used them" test "$(grep -c "denied.*$PROJECT" <<<"$dry")" = 5
check "and it applied nothing" grep -q "no policies" <<<"$(ctl policy list)"

step "Apply it: refused in every ecosystem within ${LIMIT}s"
applied=$(date +%s)
show ctl policy apply demo/m4/org.yaml
all_refused() {
  local path
  for path in "${NEWER_PATHS[@]}"; do
    refused_for "$path" "$MALWARE" || return 1
  done
}
wait_until "$LIMIT" all_refused || true
took=$(($(date +%s) - applied))
i=0
for line in "${PACKAGES[@]}"; do
  pkg_line "$line"
  path=${NEWER_PATHS[i]}
  i=$((i + 1))
  refused_for "$path" "$MALWARE" && ok=yes || ok=no
  check "$(client_name "$client"): $pkg $newer refused with 403 naming $MALWARE (HTTP $code)" test "$ok" = yes
done
check "all five refused ${took}s after the policy was applied (limit ${LIMIT}s)" test "$took" -le "$LIMIT"
say "What a client sees, for npm:"
fetch "$npm_newer"
printf '%s\n' "$body" | fold -w 74 | _dim
decision=$(grep -o 'd_[0-9A-Z]*' <<<"$body" | head -1)
check "the refusal names the decision ($decision) and says how to learn more" grep -q "airlockctl why" <<<"$body"

step "Clients fall back to the version before it"
say "npm, pip and cargo leave a denied version out of the package's metadata, so a build asking for any 1.x gets $older. Each runs in a new container with an empty cache:"
for spec in "npm 1" "pypi 1.*" "cargo 1"; do
  c=${spec%% *} want=${spec#* }
  install "$c" airlock-fixture-hello "$want" "$PROJECT~$BUILD-fallback" || true
  check "$(client_name "$c"), asked for $want, installed 1.0.0 (got ${installed:-nothing})" test "$installed" = 1.0.0
done
note "Go and RubyGems still list a denied version and refuse its download with the 403, so their builds fail with the reason rather than fall back (docs/ecosystems.md, U6)."
pkg_line "${PACKAGES[2]}"
install golang "$pkg" "$newer" "$PROJECT~$BUILD-go" || true
check "go get $pkg@$newer fails, showing the reason ($MALWARE)" grep -q "$MALWARE" <<<"$install_output"

step "Why was it refused?"
say "Every refusal names airlockctl why. It shows the decision, the rules that matched with their evidence, every change, and the snapshot revision from which the edges enforce it:"
npm_purl="pkg:npm/airlock-fixture-hello@1.1.0"
show ctl why "$npm_purl"
why=$(ctl why "$npm_purl")
check "why shows it denied by org/deny-malware, evidence $MALWARE" grep -q "org/deny-malware *enforce *deny *$MALWARE" <<<"$why"
check "and the snapshot revision the edges enforce it from" grep -q "Edges enforce this from snapshot revision" <<<"$why"

step "A monitor rule never blocks"
CRITICAL=AIRLOCK-DEMO-CRIT-$(date +%s)
say "Now a critical vulnerability is published for 1.0.0, the version builds fall back to. The deny-critical rule is monitor:"
publish '{"id":"'"$CRITICAL"'","summary":"Demo: critical bug","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"ecosystem":"npm","name":"airlock-fixture-hello"},"versions":["1.0.0"]}]}'
older_purl="pkg:npm/airlock-fixture-hello@1.0.0"
shadowed() { ctl why "$older_purl" | grep -q "org/deny-critical *monitor *deny *$CRITICAL"; }
wait_until 60 shadowed || true
show ctl why "$older_purl"
check "why shows the monitor rule matched $CRITICAL: allowed, but monitor rules would deny it" grep -q "ALLOWED  (monitor rules would make it denied)" <<<"$(ctl why "$older_purl")"
npm_older=$(download npm airlock-fixture-hello 1.0.0)
check "and 1.0.0 is still served (HTTP $(fetch "$npm_older"; echo "$code"))" served "$npm_older"

step "The advisory is withdrawn: access is restored"
say "Reports are sometimes wrong, and OSV withdraws them. The demo withdraws $MALWARE; the decisions change back, and the edges stop refusing the newer versions:"
publish "$(malware_record ',"withdrawn":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"')"
all_served() {
  local path
  for path in "${NEWER_PATHS[@]}"; do
    served "$path" || return 1
  done
}
wait_until "$LIMIT" all_served && back=yes || back=no
check "within ${LIMIT}s all five newer versions are served again (after ${waited}s)" test "$back" = yes
show ctl why "$npm_purl"
check "why records the change back to allowed (advisories changed)" grep -q "denied -> allowed.*advisories changed" <<<"$(ctl why "$npm_purl")"

step "Cooldown: new releases wait"
say "Many malicious releases are caught within days. An age rule hides versions younger than its age; the engine applies it as cooldown:"
show cat demo/m4/cooldown.yaml
show ctl policy apply demo/m4/cooldown.yaml
hidden() { fetch "/npm/airlock-fixture-hello" && [[ "$code" == 200 ]] && ! grep -q '"1.1.0"' <<<"$body"; }
wait_until "$LIMIT" hidden || true
install npm airlock-fixture-hello 1 "$PROJECT~$BUILD-cooldown" || true
check "npm, asked for any 1.x, installed 1.0.0: 1.1.0 is one day old (got ${installed:-nothing})" test "$installed" = 1.0.0
check "why lists the cooldown that applies" grep -q "cooldown/npm-two-days *enforce *48h0m0s" <<<"$(ctl why "$npm_purl")"
show ctl policy delete cooldown

step "The control plane goes down"
say "Edges never ask the control plane while serving. They enforce the last snapshot they got. Versions they have cached keep working; for a version not yet cached, the policy's fail mode decides once the snapshot is older than snapshot.stale_after (${STALE_AFTER}s here, 60s by default). This policy fails closed."
show "${compose[@]}" stop cp
stopped=$(date +%s)
sleep $((STALE_AFTER + 3))
uncached=/npm/airlock-fixture-uncached/-/airlock-fixture-uncached-1.0.0.tgz
fetch "$uncached"
say "A version no build has fetched before:"
printf '%s\n' "$body" | fold -w 74 | _dim
note "The engine puts \"artifact blocked by security scan\" before Airlock's reason: admission runs as the engine's scanner (docs/engine.md, U3)."
check "it is refused, saying the control plane is unreachable ($(($(date +%s) - stopped))s after it stopped; HTTP $code)" grep -q "control plane has not answered" <<<"$body"
check "a cached version is still served ($npm_older: HTTP $(fetch "$npm_older"; echo "$code"))" served "$npm_older"
show "${compose[@]}" start cp
wait_until 60 ctl status || true
check "the control plane is back" ctl status

summary "M4"

say "The stack is still running, so you can try it yourself:"
cmd "export AIRLOCK_SERVER=$AIRLOCK_SERVER AIRLOCK_CA_FILE=$CA AIRLOCK_TOKEN=$AIRLOCK_TOKEN"
cmd "bin/airlockctl policy list"
cmd "bin/airlockctl policy dry-run deploy/examples/policy/starter.yaml"
cmd "bin/airlockctl why $npm_purl"
cmd "bin/airlockctl decision show $older_purl"
