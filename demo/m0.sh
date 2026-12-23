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
ENGINE=http://127.0.0.1:${AIRLOCK_ENGINE_PORT:-8080}
# ──────────────────────────────────────────────────────────────────────────

case "$DEMO_UPSTREAM" in
  public) PACKAGES=("${PUBLIC_PACKAGES[@]}") where="the public registries" ;;
  fixtures) PACKAGES=("${FIXTURE_PACKAGES[@]}") where="the fixture registry (test/fixtureregistry)" ;;
  *) echo "DEMO_UPSTREAM must be public or fixtures" >&2; exit 2 ;;
esac

source third_party/engine/VERSION
export ENGINE_IMAGE
compose=(docker compose -f deploy/compose/compose.yaml)
[[ "$DEMO_UPSTREAM" == fixtures ]] && compose+=(-f deploy/compose/compose.fixtures.yaml)

trim() { # strip surrounding spaces from a settings field
  local v=${1#"${1%%[![:space:]]*}"}
  printf %s "${v%"${v##*[![:space:]]}"}"
}

client_label() { # the client's name in the proxy's metrics
  case "$1" in gem) echo rubygems ;; *) echo "$1" ;; esac
}
client_name() {
  case "$1" in npm) echo npm ;; pypi) echo pip ;; golang) echo "go get" ;; cargo) echo cargo ;; gem) echo bundler ;; esac
}

# counter hits|misses ECOSYSTEM: artifacts served from cache / fetched upstream.
counter() {
  curl -fsS "$ENGINE/metrics" | awk -v name="proxy_cache_$1_total{" -v eco="ecosystem=\"$2\"" '
    index($1, name) == 1 && index($1, eco) && index($1, "kind=\"artifact\"") { s += $2 }
    END { printf "%d\n", s }'
}

# install CLIENT PKG VERSION: install in a brand-new container (so nothing is
# cached on the client side) and set $installed to the version it got.
install() {
  local out status=0
  printf '   %s$ %s install %s %s%s %s(new %s container, empty client cache)%s\n' \
    "$B" "$(client_name "$1")" "$2" "$3" "$X" "$D" "$1" "$X"
  out=$("${compose[@]}" run --rm --no-deps -e PKG="$2" -e VERSION="$3" \
    -e GONOSUMDB=fixtures.airlock.test "client-$1" 2>&1) || status=$?
  grep -v AIRLOCK_E2E_INSTALLED <<<"$out" | tail -n 6 | _dim
  installed=$(sed -n 's/^AIRLOCK_E2E_INSTALLED=//p' <<<"$out" | tr -d '\r')
  return "$status"
}

banner "Airlock M0: packages are cached through the proxy"
say "M0 puts a caching proxy (the stock git-pkgs/proxy engine, $ENGINE_VERSION) between package managers and $where. This demo shows that:"
say "  • npm, pip, go, cargo and bundler all install through it"
say "  • a package's first install is fetched from upstream and kept"
say "  • later installs, even on a fresh machine, come from the cache"
note "Airlock's own policy, identity and reporting start in M1."

step "Start the stack from nothing"
say "Deleting any previous stack and its cache, then starting the proxy and its database."
show make reset UPSTREAM="$DEMO_UPSTREAM"
show make up UPSTREAM="$DEMO_UPSTREAM"
check "the proxy is up and healthy ($ENGINE/health)" curl -fsS "$ENGINE/health"
check "its cache starts empty" test "$(curl -fsS "$ENGINE/stats" | sed -n 's/.*"cached_artifacts": *\([0-9]*\).*/\1/p')" = 0

for line in "${PACKAGES[@]}"; do
  IFS='|' read -r client pkg version <<<"$line"
  client=$(trim "$client") pkg=$(trim "$pkg") version=$(trim "$version")
  eco=$(client_label "$client")

  step "$(client_name "$client"): $pkg $version"
  say "First install. The proxy has not seen this package, so it fetches it from upstream and caches it."
  misses0=$(counter misses "$eco")
  install "$client" "$pkg" "$version" || true
  hits1=$(counter hits "$eco") misses1=$(counter misses "$eco")
  check "$(client_name "$client") installed $pkg $version (got ${installed:-nothing})" test "$installed" = "$version"
  check "the proxy fetched it from upstream (upstream fetches: $misses0 → $misses1)" test "$misses1" -gt "$misses0"

  say "Second install, as a different CI job would: another brand-new container. The client's output looks the same; only the proxy's counters show where the bytes came from."
  install "$client" "$pkg" "$version" || true
  hits2=$(counter hits "$eco") misses2=$(counter misses "$eco")
  check "installed $version again (got ${installed:-nothing})" test "$installed" = "$version"
  check "served from the proxy's cache (cache hits: $hits1 → $hits2)" test "$hits2" -gt "$hits1"
  check "nothing fetched from upstream (upstream fetches stay at $misses2)" test "$misses2" -eq "$misses1"
done

step "What the proxy now holds"
say "Package files per ecosystem, from the proxy's metrics ($ENGINE/metrics):"
printf '\n   %s%-10s %24s %18s%s\n' "$B" ecosystem "fetched from upstream" "served from cache" "$X"
for line in "${PACKAGES[@]}"; do
  IFS='|' read -r client _ <<<"$line"
  eco=$(client_label "$(trim "$client")")
  printf '   %-10s %24s %18s\n' "$eco" "$(counter misses "$eco")" "$(counter hits "$eco")"
done
stats=$(curl -fsS "$ENGINE/stats")
echo
say "Cache contents ($ENGINE/stats): $(sed -n 's/.*"cached_artifacts": *\([0-9]*\).*/\1/p' <<<"$stats") files, $(sed -n 's/.*"total_size": *"\([^"]*\)".*/\1/p' <<<"$stats")."

step "It works from this machine too, not just from containers"
say "The proxy rewrites each package's download link to point at itself. Checking that the npm link it hands out is one your own machine can fetch:"
IFS='|' read -r _ pkg version <<<"${PACKAGES[0]}"
pkg=$(trim "$pkg") version=$(trim "$version")
tarball=$(curl -fsS "$ENGINE/npm/$pkg" | grep -o "\"tarball\": *\"[^\"]*-$version.tgz\"" | sed 's/.*: *"//; s/"$//' | head -n 1)
cmd "curl -O ${tarball:-<no link found>}"
check "the link points at the proxy ($ENGINE)" test "${tarball#"$ENGINE"/}" != "$tarball"
check "and downloads from here" curl -fsS -o /dev/null "$tarball"

summary "M0"

say "The stack is still running, so you can try it yourself:"
say "  • browse the proxy's own dashboard: $ENGINE/"
if [[ "$DEMO_UPSTREAM" == public ]]; then
  say "  • point your own client at it, e.g. in an empty folder:"
  cmd "npm install --registry $ENGINE/npm/ left-pad"
  cmd "pip download --index-url $ENGINE/pypi/simple/ requests"
  cmd "GOPROXY=$ENGINE/go go mod download -json golang.org/x/text@latest"
fi
say "  • edit the package list at the top of demo/m0.sh and run it again"
say "  • stop it with make down, or make reset to also delete the cache"
echo
