# shellcheck shell=bash
# shellcheck disable=SC2034 # Variables set here are read by the demos.
# Stack helpers shared by the milestone demos (demo/README.md): how to reach
# the dev stack, install with a real client, and read what the stack
# recorded. Source after lib.sh and after the demo's settings
# (PUBLIC_PACKAGES, FIXTURE_PACKAGES, DEMO_UPSTREAM), then call stack_init.

# stack_init: choose the package list and compose files for DEMO_UPSTREAM.
stack_init() {
  case "$DEMO_UPSTREAM" in
    public) PACKAGES=("${PUBLIC_PACKAGES[@]}") where="the public registries" ;;
    fixtures) PACKAGES=("${FIXTURE_PACKAGES[@]}") where="the fixture registry (test/fixtureregistry)" ;;
    *) echo "DEMO_UPSTREAM must be public or fixtures" >&2; exit 2 ;;
  esac
  # shellcheck source=/dev/null # Generated key=value pins.
  source third_party/engine/VERSION
  export ENGINE_IMAGE
  compose=(docker compose -f deploy/compose/compose.yaml)
  if [[ "$DEMO_UPSTREAM" == fixtures ]]; then
    compose+=(-f deploy/compose/compose.fixtures.yaml)
  fi
  # Package clients use the edge. ENGINE is the proxy's development-only
  # port, read for its cache counters; ADMIN is the edge's admin port.
  EDGE=https://localhost:${AIRLOCK_PORT:-8443}
  ENGINE=http://127.0.0.1:${AIRLOCK_ENGINE_PORT:-8080}
  ADMIN=http://127.0.0.1:${AIRLOCK_ADMIN_PORT:-9090}
  CA=deploy/compose/.certs/ca.crt
  readonly where EDGE ENGINE ADMIN CA
}

# trim: strip surrounding spaces from a settings field.
trim() {
  local v=${1#"${1%%[![:space:]]*}"}
  printf %s "${v%"${v##*[![:space:]]}"}"
}

# package_line LINE: set $client, $pkg and $version from a settings line.
package_line() {
  IFS='|' read -r client pkg version <<<"$1"
  client=$(trim "$client") pkg=$(trim "$pkg") version=$(trim "$version")
}

# client_label CLIENT: the client's ecosystem in the proxy's metrics.
client_label() {
  case "$1" in gem) echo rubygems ;; *) echo "$1" ;; esac
}

# client_eco CLIENT: the client's ecosystem in Airlock's request log.
client_eco() { echo "$1"; }

# client_cmd CLIENT PKG VERSION: the command a person would type.
client_cmd() {
  case "$1" in
    npm) echo "npm install $2@$3" ;; pypi) echo "pip install $2==$3" ;; golang) echo "go get $2@$3" ;;
    cargo) echo "cargo fetch  # Cargo.toml: $2 = \"=$3\"" ;; gem) echo "bundle install  # Gemfile: gem \"$2\", \"$3\"" ;;
  esac
}

# client_name CLIENT: what a person would call the client.
client_name() {
  case "$1" in npm) echo npm ;; pypi) echo pip ;; golang) echo "go get" ;; cargo) echo cargo ;; gem) echo bundler ;; esac
}

# counter hits|misses ECOSYSTEM: artifacts the proxy served from cache /
# fetched upstream.
counter() {
  curl -fsS "$ENGINE/metrics" | awk -v name="proxy_cache_$1_total{" -v eco="ecosystem=\"$2\"" '
    index($1, name) == 1 && index($1, eco) && index($1, "kind=\"artifact\"") { s += $2 }
    END { printf "%d\n", s }'
}

# install CLIENT PKG VERSION IDENTITY: install in a brand-new container (so
# nothing is cached on the client side), naming IDENTITY (none if empty).
# The container configures its client with `airlockctl ci env`, as a CI job
# would (test/e2e/clients/airlock-env.sh).
# Shows the last lines of the client's output and sets $installed to the
# version it got; returns the client's status.
install() {
  local out status=0 as="as $4"
  [[ -z "$4" ]] && as="naming no project"
  printf '   %s$ %s%s %s(%s; new container, empty client cache)%s\n' \
    "$B" "$(client_cmd "$1" "$2" "$3")" "$X" "$D" "$as" "$X"
  out=$("${compose[@]}" run --rm --no-deps -e PKG="$2" -e VERSION="$3" -e AIRLOCK_IDENTITY="$4" \
    -e GONOSUMDB=fixtures.airlock.test "client-$1" 2>&1) || status=$?
  # The airlockctl line says what the container configured; the demo has
  # already shown that, so leave room for the client's own output.
  install_output=$(grep -v -E 'AIRLOCK_E2E_INSTALLED|^ *Container |level=warning|^airlockctl: ' <<<"$out" || true)
  tail -n "${INSTALL_LINES:-6}" <<<"$install_output" | _dim
  installed=$(sed -n 's/^AIRLOCK_E2E_INSTALLED=//p' <<<"$out" | tr -d '\r')
  return "$status"
}

# reqlog: print the edge's request log (JSON lines).
reqlog() {
  "${compose[@]}" exec -T edge cat /var/log/airlock/requests.jsonl
}

# field NAME: from JSON lines on stdin, print each line's string or number
# field NAME (empty when absent). Records are flat, so sed suffices.
field() {
  local line
  while IFS= read -r line; do
    sed -E -n "s/.*\"$1\":\"?([^\",}]*)\"?.*/\1/p" <<<"$line"
  done
}
