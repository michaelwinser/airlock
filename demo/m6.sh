#!/usr/bin/env bash
# M6 acceptance demo: policy v2. Approvals and waivers: a version a rule
# holds for approval is refused as pending until an approver approves it;
# approving a version lifts its cooldown; a waiver is a justified,
# expiring exception; and new releases are decided from release data
# before any build asks for them.
#
#   demo/m6.sh                 offline, on the fixture registry (what CI runs)
#   DEMO_PAUSE=1 demo/m6.sh    stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).
# M6 runs on the fixture registry whatever DEMO_UPSTREAM says: it publishes
# a new release of a package, which it cannot do to a real registry.

# shellcheck disable=SC2016 # The bash -c checks read their arguments as $1, $2…
cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
PROJECT=team-a/checkout
BUILD=build-$(date +%H%M%S)
PKG=airlock-fixture-hello # a year-old 1.0.0 and a day-old 1.1.0
NEW=2.0.0                 # the release the demo publishes
FLAGGED=airlock-fixture-unseen
WAIVER_FOR=40s # how long the demo's waiver lasts
# ROADMAP M6's limit from approval to a successful install.
LIMIT=60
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
served() { fetch "$1" && [[ "$code" == 200 ]]; }
refused_for() { fetch "$1" && [[ "$code" == 403 ]] && grep -q -- "$2" <<<"$body"; }
tarball() { echo "/npm/$1/-/$1-$2.tgz"; }

# release NAME VERSION: the fixture registry publishes VERSION now.
release() {
  "${compose[@]}" exec -T fixtureregistry wget -q -O - --header "Content-Type: application/json" \
    --post-data "{\"ecosystem\":\"npm\",\"name\":\"$1\",\"version\":\"$2\"}" http://127.0.0.1:8081/_fixture/publish >/dev/null
}
# webhook TYPE TEXT: the fixture receiver got a TYPE webhook mentioning TEXT.
webhook() {
  make -s webhooks | awk '{ gsub(/\{"event":/, "\n{\"event\":"); print }' | grep "^{\"event\":\"$1\"" | grep -- "$2" >/dev/null
}

banner "Airlock M6: approvals and waivers"
say "M4's policy allows or denies. M6 adds a third answer, pending: some versions need a person's approval. This demo shows that:"
say "  • when a package in use publishes a new release, Airlock reads it from the registry and decides it before any build asks for it, opening an approval request when a rule wants one"
say "  • a build that asks for it is refused as pending, with what to do next; once an approver approves, the install succeeds within ${LIMIT}s"
say "  • approving a version also lifts its cooldown, for that version only; airlockctl why says when cooldown ends"
say "  • a waiver is a justified exception to named rules that expires by itself: when it does, the policy decides again and a webhook says so"
note "The demo runs on the fixture registry: it publishes a new release, which it cannot do to a real registry."

step "Start the stack from nothing"
show make reset UPSTREAM=fixtures
show make up UPSTREAM=fixtures
show make build

step "The organization's policy"
say "demo/m6/org.yaml: npm versions wait a week (cooldown, M4); a new major version of $PKG needs the security team's approval (new in M6: require approval); and one flagged package is denied:"
show cat demo/m6/org.yaml
show ctl policy apply demo/m6/org.yaml
check "the policy is in force" grep -q "^org " <<<"$(ctl policy list)"
wait_until 30 refused_for "$(tarball "$FLAGGED" 1.0.0)" "deny-flagged" || true

step "A build uses $PKG"
say "$PROJECT installs $PKG 1.0.0, a year old:"
install npm "$PKG" 1.0.0 "$PROJECT~$BUILD" || true
check "npm installed $PKG 1.0.0 (got ${installed:-nothing})" test "$installed" = 1.0.0

step "$PKG $NEW is released: decided before anyone asks"
say "The registry publishes $PKG $NEW. Airlock reads the releases of packages in use from each registry's API (upstream.poll_every; every 5s on this stack, hourly by default), so the policy decides $NEW before any build asks for it. The approval rule matches, so an approval request opens at once:"
release "$PKG" "$NEW"
listed() { ctl pending | grep -q "pkg:npm/$PKG@$NEW"; }
wait_until 60 listed || true
show ctl pending
check "an approval request for $PKG $NEW is open ${waited}s after the release" listed
check "no build has fetched $NEW: the request log has no request for it" \
  bash -c '! grep -q -- "$1" <<<"$2"' _ "$PKG-$NEW.tgz" "$(reqlog)"
check "the security team's webhook receiver got approval.requested" webhook approval.requested "pkg:npm/$PKG@$NEW"
show ctl why "pkg:npm/$PKG@$NEW"
why_new=$(ctl why "pkg:npm/$PKG@$NEW")
check "why: pending approval, published moments ago, in cooldown for a week" \
  bash -c 'grep -q "PENDING" <<<"$1" && grep -q "^Published " <<<"$1" && grep -q "In cooldown until .* (in 16[78]h" <<<"$1"' _ "$why_new"

step "A build asks for $NEW: pending"
say "Edges enforce the decision from the next snapshot, within a poll interval. Then a build that asks for $NEW is refused with 403, and the message says what to do:"
NEW_PATH=$(tarball "$PKG" "$NEW")
wait_until 30 refused_for "$NEW_PATH" "pending approval" || true
note "HTTP $code: $body"
check "refused as pending, naming the rule" refused_for "$NEW_PATH" "pending approval: rule org/approve-majors"
check "and the next step: airlockctl approve" grep -q "airlockctl approve pkg:npm/$PKG@$NEW" <<<"$body"

step "Approve it: installable within ${LIMIT}s"
say "An approver approves. Until M9 the name is asserted (--as, or \$AIRLOCK_AS), as identity is:"
approved_at=$(date +%s)
show ctl approve "pkg:npm/$PKG@$NEW" --as alice --reason "reviewed the 2.0 changelog"
wait_until "$LIMIT" served "$NEW_PATH" || true
took=$(($(date +%s) - approved_at))
in_time() { served "$NEW_PATH" && [[ $took -le $LIMIT ]]; }
check "$NEW is served ${took}s after the approval (limit ${LIMIT}s)" in_time
install npm "$PKG" "$NEW" "$PROJECT~$BUILD" || true
check "npm installed $PKG $NEW (got ${installed:-nothing})" test "$installed" = "$NEW"
check "the webhook receiver got approval.decided" webhook approval.decided "alice"

step "The approval lifted cooldown for $NEW only"
say "$NEW is minutes old, under the week cooldown, yet it installed: an approval lifts that version's cooldown. $PKG 1.1.0, a day old and not approved, is still hidden:"
show ctl why "pkg:npm/$PKG@$NEW"
check "why $NEW: cooldown lifted by the approval" grep -q "Cooldown is lifted: an approver approved" <<<"$(ctl why "pkg:npm/$PKG@$NEW")"
show ctl why "pkg:npm/$PKG@1.1.0"
check "why 1.1.0: in cooldown, until a week after its release" grep -q "In cooldown until " <<<"$(ctl why "pkg:npm/$PKG@1.1.0")"
fetch "$(tarball "$PKG" 1.1.0)"
check "1.1.0 is not served (HTTP $code)" test "$code" != 200

step "A waiver: an exception that expires"
say "$FLAGGED is denied by org/deny-flagged:"
FLAGGED_PATH=$(tarball "$FLAGGED" 1.0.0)
fetch "$FLAGGED_PATH"
note "HTTP $code: $body"
check "$FLAGGED 1.0.0 is refused, naming the rule" refused_for "$FLAGGED_PATH" "deny-flagged"
say "The team gets a waiver for that version: the rules it waives, a reason, and an expiry, at most 365 days. This one lasts $WAIVER_FOR:"
added=$(ctl waiver add "pkg:npm/$FLAGGED@1.0.0" --rule org/deny-flagged --expires "$WAIVER_FOR" --reason "vendor confirmed a false positive" --as alice)
printf '   %s$ ctl waiver add pkg:npm/%s@1.0.0 --rule org/deny-flagged --expires %s --reason "vendor confirmed a false positive" --as alice%s\n' "$B" "$FLAGGED" "$WAIVER_FOR" "$X"
_dim <<<"$added"
WAIVER=$(awk '{print $1}' <<<"$added")
expires=$(($(date +%s) + ${WAIVER_FOR%s}))
show ctl waiver list
wait_until 30 served "$FLAGGED_PATH" || true
check "with the waiver in force, $FLAGGED 1.0.0 is served (HTTP $code)" served "$FLAGGED_PATH"
added_and_expiring() { webhook waiver.added "$WAIVER" && webhook waiver.expiring "$WAIVER"; }
wait_until 30 added_and_expiring || true
check "webhooks: waiver.added, and waiver.expiring (it expires within a week)" added_and_expiring
say "Now the demo waits for it to expire."
sleep $((expires - $(date +%s) > 0 ? expires - $(date +%s) : 0))
wait_until 60 refused_for "$FLAGGED_PATH" "deny-flagged" || true
check "after it expires, $FLAGGED 1.0.0 is refused again, ${waited}s after expiry" refused_for "$FLAGGED_PATH" "deny-flagged"
wait_until 30 webhook waiver.expired "$WAIVER" || true
check "the webhook receiver got waiver.expired" webhook waiver.expired "$WAIVER"
show ctl why "pkg:npm/$FLAGGED@1.0.0"
check "why: the history shows the waiver added, then expired" \
  bash -c 'grep -q "waiver $2 added" <<<"$1" && grep -q "waiver $2 expired" <<<"$1"' _ "$(ctl why "pkg:npm/$FLAGGED@1.0.0")" "$WAIVER"
show ctl waiver list --all
check "waiver list --all shows it expired" grep -q "$WAIVER .* expired" <<<"$(ctl waiver list --all)"

summary "M6"

say "The stack is still running, so you can try it yourself:"
cmd "export AIRLOCK_SERVER=$AIRLOCK_SERVER AIRLOCK_CA_FILE=$CA AIRLOCK_TOKEN=$AIRLOCK_TOKEN"
cmd "bin/airlockctl pending --state approved"
cmd "bin/airlockctl request pkg:npm/$PKG@1.1.0 --reason \"urgent fix\" --as you"
cmd "bin/airlockctl waiver add pkg:npm/$FLAGGED --rule org/deny-flagged --expires 7d --reason why --as you"
cmd "bin/airlockctl why pkg:npm/$PKG@1.1.0"
cmd "make webhooks"
