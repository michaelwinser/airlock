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

# how CLIENT: what airlockctl ci env configures for CLIENT that names the
# project: the lines of its output and files that carry the build. Uses a
# scratch directory, so nothing on this machine changes.
how() {
  local eco=$1 dir
  [[ "$eco" == golang ]] && eco=go
  dir=$(mktemp -d /tmp/airlock-demo.XXXX)
  {
    bin/airlockctl ci env -o sh --url "$EDGE" --project "$PROJECT" --build "$BUILD" \
      --ecosystems "$eco" --dir "$dir" --cargo-home "$dir/cargo" 2>/dev/null
    find "$dir" -type f -exec cat {} +
  } | grep -F "~$BUILD"
  rm -rf "$dir"
}

log_lines() { reqlog | wc -l | tr -d ' '; }

banner "Airlock M1: every package fetch names its project"
say "M1 puts Airlock's edge in front of the caching proxy from M0. Package managers now talk to Airlock at $EDGE, and each must say which project (and, in CI, which build) it is fetching for. This demo shows that:"
say "  • a fetch that names no project is refused, and told how to fix it"
say "  • npm, pip, go, cargo and bundler name it in their usual credentials, configured by airlockctl"
say "  • every request is recorded with who made it, package downloads included"
say "  • the proxy's own admin pages are not reachable through Airlock"
say "  • and all of it adds well under 5 ms to a cached download"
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

step "airlockctl writes the configuration"
say "The refusals point at airlockctl, which prints each client's configuration so nobody writes it by hand. For a person setting up a project or a laptop:"
show make build
show bin/airlockctl setup pypi --url "$EDGE" --project "$PROJECT"
index=$(bin/airlockctl setup pypi --url "$EDGE" --project "$PROJECT" | sed -n "s/^export PIP_INDEX_URL='\(.*\)'$/\1/p")
package_line "${PACKAGES[1]}"
start=$(log_lines)
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" "${index}$pkg/")
check "the index URL it printed works: $pkg's page → $code" test "$code" = 200
# A record with no build has no build field.
named=$(reqlog | tail -n +"$((start + 1))" | grep -c "\"project\":\"$PROJECT\",\"ecosystem\"" || true)
check "and Airlock recorded that request as $PROJECT" test "$named" -eq 1
say "A CI job needs every client set up, without changing the repository. airlockctl ci env writes the few files the clients need into a scratch directory and prints environment variables that point the clients at them. In Forgejo or GitHub Actions the project and build default to the repository and the run, and the output goes straight into \$GITHUB_ENV:"
scratch=$(mktemp -d /tmp/airlock-demo.XXXX)
show bin/airlockctl ci env --url "$EDGE" --project "$PROJECT" --build "$BUILD" --dir "$scratch" --cargo-home "$scratch/cargo"
vars=$(bin/airlockctl ci env --url "$EDGE" --project "$PROJECT" --build "$BUILD" --dir "$scratch" --cargo-home "$scratch/cargo" 2>/dev/null)
check "it configured all five clients as $WHO" test "$(grep -c -E 'NPM_CONFIG_USERCONFIG|PIP_INDEX_URL=.*~'"$BUILD"'|NETRC|AIRLOCK_TOKEN=.*~'"$BUILD"'|BUNDLE_USER_CONFIG' <<<"$vars")" -eq 5
check "and no GOPROXY fallback that would bypass Airlock (no \",direct\")" test "$(grep -c direct <<<"$vars")" -eq 0
rm -rf "$scratch"
say "The example Forgejo Actions pipeline deploy/examples/forgejo-actions/build.yaml does this once per job, before any install (this demo does not run it):"
show grep -n 'airlockctl ci env >>' deploy/examples/forgejo-actions/build.yaml
say "Each install below runs in a fresh container that configures itself exactly this way, with no configuration in the project."

for line in "${PACKAGES[@]}"; do
  package_line "$line"
  eco=$(client_eco "$client")
  step "$(client_name "$client") names $WHO"
  say "The name travels in the client's usual credential setting. What airlockctl ci env set for $(client_name "$client"):"
  while IFS= read -r l; do cmd "$l"; done < <(how "$client")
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

step "Airlock adds almost no delay"
say "Every request now passes through the edge: TLS, the identity check, the request log. The goal for M1 is under 5 ms added to the slowest 1% (p99) of cache hits. This fetches one cached package 1000 times straight from the proxy and 1000 times through Airlock, interleaved, and compares them:"
cmd "make bench"
bench=$(make --no-print-directory bench UPSTREAM="$DEMO_UPSTREAM" 2>&1) && bench_ok=yes || bench_ok=no
# go test indents logged lines by 8 spaces; keep the table's own alignment.
sed -n '/cache-hit latency/,/added by the edge/p' <<<"$bench" | sed 's/^        /     /'
added=$(sed -n 's/.*AIRLOCK_P99_ADDED_MS=//p' <<<"$bench")
check "the edge adds ${added:-?} at p99, under the 5 ms budget" test "$bench_ok" = yes -a -n "$added"
note "Measured on this machine, over Docker's port forwarding; both paths cross it, so the difference is the edge. Differences under about half a millisecond are noise, and can come out negative."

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
  say "  • or point this shell's npm and pip at Airlock (until you close the shell):"
  cmd "eval \"\$(bin/airlockctl ci env -o sh --url $EDGE --project my-project --ca-file $CA --ecosystems npm,pypi)\""
  cmd "npm install left-pad"
fi
say "  • see what airlockctl would configure for any ecosystem:"
cmd "bin/airlockctl setup all --url $EDGE --project my-project"
say "  • change PROJECT, BUILD or the packages at the top of demo/m1.sh and run it again"
say "  • stop it with make down, or make reset to also delete the cache and logs"
echo
