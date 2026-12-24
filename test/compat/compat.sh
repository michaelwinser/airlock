#!/usr/bin/env bash
# Cross-plane compatibility (ARCH-TEST-5, ARCH-API-4): the previous
# milestone's end-to-end suite must pass with either plane upgraded.
#
#   test/compat/compat.sh new-edge   this edge, the previous control plane
#   test/compat/compat.sh new-cp     the previous edge, this control plane
#   test/compat/compat.sh            both
#
# The previous milestone is test/compat/PREVIOUS. Each mode starts its own
# clean stack (make reset) on the fixture registry, swaps the control
# plane's image for the other version's, and runs that milestone's suite
# from a worktree of it. It leaves the stack running.
set -euo pipefail
cd "$(dirname "$0")/../.."
here=$PWD
# shellcheck source=/dev/null # Key=value pins.
source test/compat/PREVIOUS
work=${COMPAT_DIR:-$here/.compat}
prev=$work/$MILESTONE

log() { printf '\n== compat: %s\n' "$*"; }

# worktree: check out the previous milestone in $prev.
worktree() {
  if [[ ! -d $prev ]]; then
    git worktree add --detach "$prev" "$REF" >/dev/null
  fi
  git -C "$prev" checkout -q --detach "$REF"
}

# override TREE IMAGE: a compose file that runs the control plane from
# IMAGE, built from TREE, instead of building it from the stack's tree.
override() {
  docker build -q -f "$1/deploy/docker/airlock-cp.Dockerfile" -t "$2" "$1" >/dev/null
  cat >"$work/cp-$3.yaml" <<YAML
services:
  cp:
    build: !reset null
    image: $2
    pull_policy: never
YAML
  echo "$work/cp-$3.yaml"
}

# run STACK-TREE CP-TREE LABEL: start STACK-TREE's stack with CP-TREE's
# control plane, and run the previous milestone's suite against it.
run() {
  local stack=$1 cp=$2 label=$3 file
  file=$(override "$cp" "airlock-compat-cp:$label" "$label")
  local compose="docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.fixtures.yaml -f $file"
  log "$label: the stack from $(git -C "$stack" rev-parse --short HEAD), the control plane from $(git -C "$cp" rev-parse --short HEAD)"
  make -C "$here" reset >/dev/null
  make -C "$stack" up COMPOSE="$compose"
  # The suite reads the stack's development CA and snapshot key from its
  # own tree.
  if [[ $stack != "$prev" ]]; then
    rm -rf "$prev/deploy/compose/.certs"
    cp -R "$stack/deploy/compose/.certs" "$prev/deploy/compose/.certs"
  fi
  rm -rf "$prev/deploy/compose/.bin" # Docker makes a missing mount source a directory.
  make -C "$prev" ctl-linux >/dev/null # The client containers' airlockctl.
  log "$label: the $MILESTONE suite"
  suite "$label"
}

# suite LABEL: the previous milestone's e2e suite. Its tests are fixed at
# that commit, races included, so tests that fail are run once more on
# their own, and the log names them.
suite() {
  local out failed status=0
  out=$work/suite-$1.log
  (cd "$prev" && ENGINE_IMAGE=$(sed -n 's/^ENGINE_IMAGE=//p' third_party/engine/VERSION) E2E_UPSTREAM=fixtures \
    go test -tags e2e -count=1 -v ./test/e2e/) 2>&1 | tee "$out" || status=$?
  [[ $status == 0 ]] && return 0
  failed=$(sed -n 's/^--- FAIL: \(Test[^ ]*\) .*/\1/p' "$out" | paste -sd '|' -)
  if [[ -z $failed ]]; then
    return "$status"
  fi
  log "$1: $failed failed; running them once more"
  (cd "$prev" && ENGINE_IMAGE=$(sed -n 's/^ENGINE_IMAGE=//p' third_party/engine/VERSION) E2E_UPSTREAM=fixtures \
    go test -tags e2e -count=1 -v -run "^($failed)\$" ./test/e2e/)
  log "$1: $failed passed on the second run"
}

mkdir -p "$work"
worktree
case "${1:-both}" in
  new-edge) run "$here" "$prev" new-edge ;;
  new-cp) run "$prev" "$here" new-cp ;;
  both) run "$here" "$prev" new-edge && run "$prev" "$here" new-cp ;;
  *) echo "usage: $0 [new-edge|new-cp]" >&2; exit 2 ;;
esac
log "passed: the $MILESTONE suite (${1:-new-edge and new-cp})"
