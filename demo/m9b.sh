#!/usr/bin/env bash
# M9b acceptance demo: the web UI, with local accounts and roles. People
# sign in with an account from a users file; each one's roles decide what
# they may do, in the UI and the API alike; a version waiting for the
# security team's approval is approved in the UI by a member of it, and
# the build that was refused then installs it.
#
#   demo/m9b.sh                 offline, on the fixture registry (what CI runs)
#   DEMO_PAUSE=1 demo/m9b.sh    stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).
# M9b runs on the fixture registry whatever DEMO_UPSTREAM says: it
# publishes a release.

# shellcheck disable=SC2016 # The bash -c checks read their arguments as $1, $2…
cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
TEAM=team-a/checkout
PKG=airlock-fixture-hello # a year-old 1.0.0
NEW=2.0.0                 # the release the demo publishes; needs approval
FIXTURE_PACKAGES=()
PUBLIC_PACKAGES=()
DEMO_UPSTREAM=fixtures
# ──────────────────────────────────────────────────────────────────────────

source demo/stack.sh
stack_init
CP=https://localhost:8444
export AIRLOCK_SERVER=$CP AIRLOCK_CA_FILE=$CA
export AIRLOCK_TOKEN=${AIRLOCK_ADMIN_TOKEN:-dev-admin-token-0123456789abcdef}
ctl() { bin/airlockctl "$@"; }
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
PURL=pkg:npm/$PKG@$NEW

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
# fetch IDENTITY PATH: GET PATH through the edge; sets $code.
fetch() {
  code=$(curl -sS --cacert "$CA" -H "Authorization: Bearer $1" -o /dev/null -w '%{http_code}' "$EDGE$2") || code=000
}
tarball() { echo "/npm/$1/-/$1-$2.tgz"; }
release() {
  "${compose[@]}" exec -T fixtureregistry wget -q -O - --header "Content-Type: application/json" \
    --post-data "{\"ecosystem\":\"npm\",\"name\":\"$1\",\"version\":\"$2\"}" http://127.0.0.1:8081/_fixture/publish >/dev/null
}

# A browser, per person: a cookie jar. Pages land in $WORK/NAME.html, and
# $status is the last HTTP status.
#   browse NAME GET PATH
#   browse NAME POST PATH FIELD=VALUE... (with the CSRF token of NAME's last page)
browse() {
  local who=$1 method=$2 page=$3 csrf args=()
  shift 3
  if [[ $method == POST ]]; then
    csrf=$(grep -o 'name="csrf" value="[0-9a-f]*"' "$WORK/$who.html" 2>/dev/null | head -1 | cut -d'"' -f4 || true)
    [[ -n $csrf ]] && args+=(--data-urlencode "csrf=$csrf")
    for f in "$@"; do args+=(--data-urlencode "$f"); done
  fi
  status=$(curl -sS -L --cacert "$CA" -b "$WORK/$who.jar" -c "$WORK/$who.jar" "${args[@]}" \
    -o "$WORK/$who.html" -w '%{http_code}' "$CP$page") || status=000
}
sign_in() { browse "$1" POST /ui/login "name=$1" "password=$1-dev-password"; }
# text NAME: the main part of NAME's last page, as text.
text() {
  sed -n '/<main>/,/<\/main>/p' "$WORK/$1.html" | sed -e 's/<[^>]*>/ /g' -e 's/&#34;/"/g' -e 's/&amp;/\&/g' |
    tr -s ' \t' ' ' | sed 's/^ //' | grep -v '^ *$' || true
}
on_page() { grep -F -- "$2" "$WORK/$1.html" >/dev/null; }

banner "Airlock M9b: the web UI, with accounts and roles"
say "Until now everything went through airlockctl with one admin token. M9b adds people. This demo shows that:"
say "  • people sign in with an account from a users file (name, bcrypt hash, roles); a single sign-on provider replaces that file in M10, the rest unchanged"
say "  • roles decide what each person may do, checked by the API for every request, from the UI or not: viewer, developer, policy-admin, approver:<group>, admin"
say "  • the web UI shows the pending queue, projects, packages, findings and every report, and acts on approvals and waivers"
say "  • an approval made in the UI is attributed to the person who made it, and unblocks the build"

step "Start the stack from nothing"
say "The development stack's users file is deploy/compose/users.yaml. Each account's password is <name>-dev-password, for development only:"
show make reset UPSTREAM=fixtures
show make up UPSTREAM=fixtures
show make build
show bash -c "grep -E '^  - name:|^    roles:' deploy/compose/users.yaml | paste - - | sed -E 's/ *- name: ([a-z]+) *roles: (.*)/\1  \2/'"
say "A hash for a new account comes from airlockctl auth hash-password; the file reloads by itself when it changes."
check "five accounts, each with a bcrypt hash" test "$(grep -c 'password_hash: "\$2[aby]\$1[0-9]\$' deploy/compose/users.yaml)" = 5

step "A version waits for the security team"
say "The policy: a new major version of $PKG needs the security team's approval."
show cat demo/m9b/org.yaml
show ctl policy apply demo/m9b/org.yaml
install npm "$PKG" 1.0.0 "$TEAM~ci-1" || true
check "$TEAM installed npm $PKG 1.0.0" test "$installed" = 1.0.0
say "The registry publishes $PKG $NEW, and the next build asks for it:"
release "$PKG" "$NEW"
wait_until 60 bash -c 'bin/airlockctl pending | grep -q "$1"' _ "$PURL" || true
wait_until 30 bash -c 'test "$(curl -sS --cacert "$1" -H "Authorization: Bearer $2" -o /dev/null -w "%{http_code}" "$3")" = 403' _ "$CA" "$TEAM~ci-2" "$EDGE$(tarball "$PKG" "$NEW")" || true
fetch "$TEAM~ci-2" "$(tarball "$PKG" "$NEW")"
check "$PKG $NEW is refused as pending (got $code)" test "$code" = 403

step "Sign in"
say "Browse to $CP/ (the demo uses curl with a cookie jar, as a browser would). A wrong password is refused:"
browse vera POST /ui/login name=vera password=wrong
show text vera
check "a wrong password is refused: HTTP 401, \"wrong name or password\"" bash -c 'test "$1" = 401 && grep -F "wrong name or password" "$2"' _ "$status" "$WORK/vera.html"
say "vera is a viewer. Signed in, she sees the overview:"
sign_in vera
show text vera
check "vera is signed in, on the overview (HTTP $status)" bash -c 'test "$1" = 200 && grep -F ">vera<" "$2"' _ "$status" "$WORK/vera.html"
say "The same accounts sign in to the API, for scripts: POST /v1/sessions returns a session token, and GET /v1/me says who it is:"
token=$(curl -sS --cacert "$CA" -H 'Content-Type: application/json' -d '{"name":"dev","password":"dev-dev-password"}' "$CP/v1/sessions" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
me=$(curl -sS --cacert "$CA" -H "Authorization: Bearer $token" "$CP/v1/me")
cmd "curl -H 'Authorization: Bearer ${token:0:8}…' $CP/v1/me"
show echo "$me"
check "dev's token is a session (als_…) for dev, a developer" bash -c '[[ $1 == als_* ]] && grep -F "\"name\":\"dev\"" <<<"$2" && grep -F "\"developer\"" <<<"$2"' _ "$token" "$me"

step "What each role may do"
say "vera opens the pending queue. She sees $PKG $NEW and what it needs, but no approve button:"
browse vera GET /ui/pending
show text vera
check "vera's pending page lists $PURL" on_page vera "$PURL"
check "and offers her no decide form" bash -c '! grep -F "action=\"/ui/approvals/decide\"" "$1"' _ "$WORK/vera.html"
say "The button is only a convenience: the API decides. vera posts the approval anyway:"
browse vera POST /ui/approvals/decide "purl=$PURL" decision=approve back=/ui/pending
show text vera
check "refused, HTTP 403, with the reason" bash -c 'test "$1" = 403 && grep -F "cannot" "$2"' _ "$status" "$WORK/vera.html"
say "dev, a developer, may ask for an approval but not grant one. Through the API, with dev's session token:"
cmd "curl -H 'Authorization: Bearer ${token:0:8}…' -d '{\"purl\":\"$PURL\",\"decision\":\"approve\",\"by\":\"dev\"}' $CP/v1/approvals:decide"
# api METHOD PATH BODY: the API as dev; sets $status and $out.
api() {
  out=$(curl -sS --cacert "$CA" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -X "$1" -d "$3" -o - -w '\n%{http_code}' "$CP$2")
  status=$(tail -1 <<<"$out") out=$(sed '$d' <<<"$out")
}
api POST /v1/approvals:decide "{\"purl\":\"$PURL\",\"decision\":\"approve\",\"by\":\"dev\"}"
show echo "HTTP $status $out"
check "dev approving: HTTP 403, dev's roles named" bash -c 'test "$1" = 403 && grep -F "dev cannot POST /v1/approvals:decide with roles developer" <<<"$2"' _ "$status" "$out"
say "Nor may anyone act in another's name: what a person does is recorded as them. dev asking for the approval as alice is refused:"
cmd "curl -H 'Authorization: Bearer ${token:0:8}…' -d '{\"purl\":\"$PURL\",\"reason\":\"needed\",\"by\":\"alice\"}' $CP/v1/approvals"
api POST /v1/approvals "{\"purl\":\"$PURL\",\"reason\":\"needed\",\"by\":\"alice\"}"
show echo "HTTP $status $out"
check "dev asking as alice: refused, HTTP 400 (got $status)" bash -c 'test "$1" = 400 && grep -F "by must be dev" <<<"$2"' _ "$status" "$out"

step "alice approves it in the UI"
say "alice is an approver for the security group. Her pending page has the approve and deny buttons:"
sign_in alice
browse alice GET /ui/pending
check "alice's pending page offers her the decide form" on_page alice 'action="/ui/approvals/decide"'
browse alice POST /ui/approvals/decide "purl=$PURL" decision=approve reason="reviewed the changelog" back=/ui/pending
show text alice
check "approved: the page says so" bash -c 'test "$1" = 200 && grep -F "Approved $2" "$3"' _ "$status" "$PURL" "$WORK/alice.html"
check "the pending queue is empty" bash -c 'grep -F "Nothing is waiting" "$1"' _ "$WORK/alice.html"
say "The edges have the new decision within seconds; the build that was refused installs $NEW:"
wait_until 60 bash -c 'test "$(curl -sS --cacert "$1" -H "Authorization: Bearer $2" -o /dev/null -w "%{http_code}" "$3")" = 200' _ "$CA" "$TEAM~ci-3" "$EDGE$(tarball "$PKG" "$NEW")" || true
install npm "$PKG" "$NEW" "$TEAM~ci-3" || true
check "$TEAM installed npm $PKG $NEW" test "$installed" = "$NEW"
say "The approval is attributed to alice, with her reason:"
show ctl pending --state approved
decided=$(curl -sS --cacert "$CA" -H "Authorization: Bearer $AIRLOCK_TOKEN" "$CP/v1/approvals/$(printf %s "$PURL" | sed 's/:/%3A/; s#/#%2F#g; s/@/%40/')")
check "decided by alice, reason \"reviewed the changelog\"" bash -c 'grep -F "\"decided_by\":\"alice\"" <<<"$1" && grep -F "reviewed the changelog" <<<"$1"' _ "$decided"

users() { bin/airlockctl package users "$PURL" | grep -F "$TEAM"; }
wait_until 60 users || true # The edge ships the install's events within seconds.

step "The package page"
say "Any signed-in person can look a version up: its decision and why, its history, who uses it, and its findings:"
browse vera GET "/ui/package?purl=$PURL"
show text vera
check "allowed, approved by the approve-majors rule" bash -c 'grep -F "state-allowed" "$1" && grep -F "org/approve-majors" "$1" && grep -F "approved" "$1"' _ "$WORK/vera.html"
check "used by $TEAM" on_page vera "$TEAM"

step "Sign out"
browse alice POST /ui/logout
check "alice is signed out, back at the sign-in page" bash -c 'test "$1" = 200 && grep -F "Sign in" "$2"' _ "$status" "$WORK/alice.html"
browse alice GET /ui/pending
check "her old cookie opens nothing" bash -c 'grep -F "name=\"password\"" "$1"' _ "$WORK/alice.html"
say "Try it yourself while the stack is up: $CP/ui/ as alice / alice-dev-password (or ada, the admin; pat, a policy admin; dev; vera)."

summary M9b
