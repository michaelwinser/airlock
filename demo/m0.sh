#!/usr/bin/env bash
# M0 acceptance demo: packages are cached through the proxy.
#
#   demo/m0.sh                         real registries (npmjs, PyPI, ...)
#   DEMO_UPSTREAM=fixtures demo/m0.sh  offline, synthetic packages (what CI runs)
#   DEMO_PAUSE=1 demo/m0.sh            stop after each step
#
# It deletes and recreates the dev stack's volumes (cache and database).

cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
# One line per ecosystem: client | package | version. Pick any package you
# like for the public run; a version that is not the newest works too.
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
IDENTITY=demo-m0 # the project the installs name (see demo/m1.sh)
# ──────────────────────────────────────────────────────────────────────────

source demo/stack.sh
stack_init

banner "Airlock M0: packages are cached through the proxy"
say "M0 puts a caching proxy (the stock git-pkgs/proxy engine, $ENGINE_VERSION) between package managers and $where. This demo shows that:"
say "  • npm, pip, go, cargo and bundler all install through it"
say "  • a package's first install is fetched from upstream and kept"
say "  • later installs, even on a fresh machine, come from the cache"
note "Since M1 the clients reach the proxy through Airlock's edge, naming a project ($IDENTITY); demo/m1.sh shows that part."

step "Start the stack from nothing"
say "Deleting any previous stack and its cache, then starting the proxy and its database."
show make reset UPSTREAM="$DEMO_UPSTREAM"
show make up UPSTREAM="$DEMO_UPSTREAM"
check "the proxy is up and healthy ($ENGINE/health)" curl -fsS "$ENGINE/health"
check "its cache starts empty" test "$(curl -fsS "$ENGINE/stats" | sed -n 's/.*"cached_artifacts": *\([0-9]*\).*/\1/p')" = 0

for line in "${PACKAGES[@]}"; do
  package_line "$line"
  eco=$(client_label "$client")

  step "$(client_name "$client"): $pkg $version"
  say "First install. The proxy has not seen this package, so it fetches it from upstream and caches it."
  misses0=$(counter misses "$eco")
  install "$client" "$pkg" "$version" "$IDENTITY" || true
  hits1=$(counter hits "$eco") misses1=$(counter misses "$eco")
  check "$(client_name "$client") installed $pkg $version (got ${installed:-nothing})" test "$installed" = "$version"
  check "the proxy fetched it from upstream (upstream fetches: $misses0 → $misses1)" test "$misses1" -gt "$misses0"

  say "Second install, as a different CI job would: another brand-new container. The client's output looks the same; only the proxy's counters show where the bytes came from."
  install "$client" "$pkg" "$version" "$IDENTITY" || true
  hits2=$(counter hits "$eco") misses2=$(counter misses "$eco")
  check "installed $version again (got ${installed:-nothing})" test "$installed" = "$version"
  check "served from the proxy's cache (cache hits: $hits1 → $hits2)" test "$hits2" -gt "$hits1"
  check "nothing fetched from upstream (upstream fetches stay at $misses2)" test "$misses2" -eq "$misses1"
done

step "What the proxy now holds"
say "Package files per ecosystem, from the proxy's metrics ($ENGINE/metrics):"
printf '\n   %s%-10s %24s %18s%s\n' "$B" ecosystem "fetched from upstream" "served from cache" "$X"
for line in "${PACKAGES[@]}"; do
  package_line "$line"
  eco=$(client_label "$client")
  printf '   %-10s %24s %18s\n' "$eco" "$(counter misses "$eco")" "$(counter hits "$eco")"
done
stats=$(curl -fsS "$ENGINE/stats")
echo
say "Cache contents ($ENGINE/stats): $(sed -n 's/.*"cached_artifacts": *\([0-9]*\).*/\1/p' <<<"$stats") files, $(sed -n 's/.*"total_size": *"\([^"]*\)".*/\1/p' <<<"$stats")."

step "It works from this machine too, not just from containers"
say "The proxy rewrites each package's download link to point at Airlock. Checking that the npm link it hands out is one your own machine can fetch:"
package_line "${PACKAGES[0]}"
tarball=$(curl -fsS --cacert "$CA" -H "Authorization: Bearer $IDENTITY" "$EDGE/npm/$pkg" | grep -o "\"tarball\": *\"[^\"]*-$version.tgz\"" | sed 's/.*: *"//; s/"$//' | head -n 1)
cmd "curl --cacert $CA -H 'Authorization: Bearer $IDENTITY' -O ${tarball:-<no link found>}"
check "the link points at Airlock ($EDGE)" test "${tarball#"$EDGE"/}" != "$tarball"
check "and downloads from here" curl -fsS --cacert "$CA" -H "Authorization: Bearer $IDENTITY" -o /dev/null "$tarball"

summary "M0"

say "The stack is still running, so you can try it yourself:"
say "  • browse the proxy's own dashboard (development only): $ENGINE/"
if [[ "$DEMO_UPSTREAM" == public ]]; then
  say "  • point your own client at it, e.g. in an empty folder (any project name works):"
  cmd "NODE_EXTRA_CA_CERTS=$CA npm install --registry $EDGE/npm/ --//localhost:${AIRLOCK_PORT:-8443}/npm/:_authToken=me left-pad"
  cmd "pip download --cert $CA --index-url https://me:x@localhost:${AIRLOCK_PORT:-8443}/pypi/simple/ requests"
fi
say "  • edit the package list at the top of demo/m0.sh and run it again"
say "  • stop it with make down, or make reset to also delete the cache"
echo
