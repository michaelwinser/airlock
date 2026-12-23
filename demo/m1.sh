#!/usr/bin/env bash
# M1 acceptance demo: every package fetch names its project.
#
#   demo/m1.sh                         real registries (npmjs, PyPI, ...)
#   DEMO_UPSTREAM=fixtures demo/m1.sh  offline, synthetic packages (what CI runs)
#   DEMO_PAUSE=1 demo/m1.sh            stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).

cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
# The project and CI build the installs claim to be. Any lowercase project
# path works (team-a/payments-api); the build is any CI run identifier.
PROJECT=payments-api
BUILD=build-$(date +%H%M%S)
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
WHO="$PROJECT~$BUILD"

# The path of the package file each client downloads, as the request log
# records it.
artifact_pattern() {
  case "$1" in
    npm) echo '^/npm/.+/-/.+\.tgz$' ;; pypi) echo '^/pypi/packages/.+\.(whl|tar\.gz)$' ;;
    golang) echo '^/go/.+/@v/.+\.zip$' ;; cargo) echo '^/cargo/(crates/.+/download|.+\.crate)$' ;;
    gem) echo '^/gem/gems/.+\.gem$' ;;
  esac
}

# how CLIENT: the one line of client configuration that names the project
# (DESIGN §5.2; airlockctl setup prints it in full).
how() {
  local host=${EDGE#https://}
  case "$1" in
    npm) echo ".npmrc:  //$host/npm/:_authToken=$WHO" ;;
    pypi) echo "pip:     --index-url https://$WHO:x@$host/pypi/simple/" ;;
    golang) echo ".netrc:  machine $host login $WHO password x" ;;
    cargo) echo "env:     CARGO_REGISTRIES_AIRLOCK_TOKEN=$WHO" ;;
    gem) echo "bundler: bundle config set --global $EDGE/gem/ $WHO:x" ;;
  esac
}

log_lines() { reqlog | wc -l | tr -d ' '; }

banner "Airlock M1: every package fetch names its project"
say "M1 puts Airlock's edge in front of the caching proxy from M0. Package managers now talk to Airlock at $EDGE, and each must say which project (and, in CI, which build) it is fetching for. This demo shows that:"
say "  • a fetch that names no project is refused, and told how to fix it"
say "  • npm, pip, go, cargo and bundler name it in their usual credentials"
say "  • every request is recorded with who made it, package downloads included"
say "  • the proxy's own admin pages are not reachable through Airlock"
note "In M1 the name is taken on trust (asserted identity, PRD decision D6); verified tokens come in M10."

step "Start the stack from nothing"
show make reset UPSTREAM="$DEMO_UPSTREAM"
show make up UPSTREAM="$DEMO_UPSTREAM"
check "Airlock's edge is up and can reach the proxy ($ADMIN/readyz)" curl -fsS "$ADMIN/readyz"

step "A fetch that names no project is refused"
say "Asking Airlock for a package index with no credentials at all:"
show curl -sS --cacert "$CA" "$EDGE/pypi/simple/six/" || true
check "refused with 401" test "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" "$EDGE/pypi/simple/six/")" = 401
say "Package managers show it too. npm and go print Airlock's explanation:"
start=$(log_lines)
package_line "${PACKAGES[0]}"
install npm "$pkg" "$version" "" && refused=no || refused=yes
check "npm's install failed" test "$refused" = yes
check "and npm showed why and what to do (airlockctl setup npm)" grep -q "airlockctl setup npm" <<<"$install_output"
package_line "${PACKAGES[2]}"
INSTALL_LINES=2 install golang "$pkg" "$version" "" && refused=no || refused=yes
check "go's download failed, with the same explanation" grep -q "airlockctl setup golang" <<<"$install_output"
refusals=$(reqlog | tail -n +"$((start + 1))" | grep -c '"outcome":"no_identity"' || true)
check "Airlock recorded the refusals in its request log ($refusals)" test "$refusals" -gt 0
forwarded=$(reqlog | tail -n +"$((start + 1))" | grep -c '"outcome":"forwarded"' || true)
check "and nothing reached the proxy without a project ($forwarded forwarded)" test "$forwarded" -eq 0

for line in "${PACKAGES[@]}"; do
  package_line "$line"
  eco=$(client_eco "$client")
  step "$(client_name "$client") names $WHO"
  say "The client's usual credential field carries the name. For $(client_name "$client"):"
  cmd "$(how "$client")"
  start=$(log_lines)
  install "$client" "$pkg" "$version" "$WHO" || true
  check "$(client_name "$client") installed $pkg $version (got ${installed:-nothing})" test "$installed" = "$version"

  recs=$(reqlog | tail -n +"$((start + 1))" | grep "\"ecosystem\":\"$eco\"" || true)
  total=$(grep -c . <<<"$recs" || true)
  named=$(grep -c "\"project\":\"$PROJECT\",\"build\":\"$BUILD\"" <<<"$recs" || true)
  # Cargo asks for its config.json once without credentials, and sends its
  # token after the 401 (docs/ecosystems.md); everything else is named.
  probes=$(grep '"outcome":"no_identity"' <<<"$recs" | grep -c '"path":"/cargo/config.json"' || true)
  download=$(field path <<<"$(grep "\"build\":\"$BUILD\"" <<<"$recs")" | grep -E "$(artifact_pattern "$client")" | head -n 1 || true)
  check "all $((total - probes)) of its requests were recorded as $WHO" test "$named" -eq "$((total - probes))" -a "$named" -gt 0
  [[ "$probes" -gt 0 ]] && note "(plus Cargo's $probes unauthenticated config.json probe, answered with the 401 that makes it send its token)"
  check "including the package download: ${download:-none found}" test -n "$download"
done

step "The request log"
say "Every line of Airlock's request log says who asked for what. The last few:"
printf '\n   %s%-8s %-28s %-7s %-6s %s%s\n' "$B" time "project~build" eco status path "$X"
reqlog | tail -n 8 | while IFS= read -r rec; do
  t=$(field time <<<"$rec") p=$(field project <<<"$rec") b=$(field build <<<"$rec")
  printf '   %-8s %-28s %-7s %-6s %s\n' "${t:11:8}" "${p:--}${b:+~$b}" "$(field ecosystem <<<"$rec")" \
    "$(field status <<<"$rec")" "$(field path <<<"$rec" | cut -c1-60)"
done
echo
say "Each line also has the request ID, source address, user agent, bytes and duration. Full log:"
cmd "make requests"

step "The proxy's admin pages stay private"
say "The proxy has its own dashboard and API (/ui, /api, /metrics). Through Airlock, even with a project name, they do not exist:"
hidden=0
for p in /ui /api/packages /metrics /stats; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" -H "Authorization: Bearer $WHO" "$EDGE$p")
  printf '   %s$ GET %s%s → %s\n' "$B" "$p" "$X" "$code"
  [[ "$code" == 404 ]] && hidden=$((hidden + 1))
done
check "all four are 404 through Airlock" test "$hidden" -eq 4

step "Rollout switch: admitting unnamed fetches"
say "To roll Airlock out without breaking CI jobs that are not configured yet, an operator can admit unnamed fetches and record them as anonymous (identity.allow_anonymous). Restarting the edge with it on:"
AIRLOCK_ALLOW_ANONYMOUS=true show "${compose[@]}" up -d --wait edge
start=$(log_lines)
package_line "${PACKAGES[1]}"
INSTALL_LINES=2 install pypi "$pkg" "$version" "" || true
check "pip installed $pkg with no project named (got ${installed:-nothing})" test "$installed" = "$version"
anon=$(reqlog | tail -n +"$((start + 1))" | grep -c '"anonymous":true' || true)
check "and Airlock recorded its $anon requests as anonymous" test "$anon" -gt 0
say "Switching it back off (the default):"
show "${compose[@]}" up -d --wait edge
check "unnamed fetches are refused again" test "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" "$EDGE/pypi/simple/six/")" = 401

summary "M1"

say "The stack is still running, so you can try it yourself:"
say "  • watch the request log while you install things:"
cmd "make requests"
say "  • fetch through Airlock from this machine as any project you like:"
cmd "curl --cacert $CA -u my-project~my-build:x $EDGE/pypi/simple/${pkg}/"
if [[ "$DEMO_UPSTREAM" == public ]]; then
  cmd "NODE_EXTRA_CA_CERTS=$CA npm install --registry $EDGE/npm/ --//${EDGE#https://}/npm/:_authToken=my-project left-pad"
fi
say "  • change PROJECT, BUILD or the packages at the top of demo/m1.sh and run it again"
say "  • stop it with make down, or make reset to also delete the cache and logs"
echo
