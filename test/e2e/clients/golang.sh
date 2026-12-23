#!/bin/sh
# Fetch module $PKG@$VERSION through GOPROXY=$AIRLOCK_URL/go (no ",direct",
# so nothing bypasses the edge), naming $AIRLOCK_IDENTITY in .netrc (none if
# empty); print the resolved version. Configuration as in DESIGN §5.2: the
# .netrc machine includes the port (docs/ecosystems.md).
set -eu
export GOPROXY="$AIRLOCK_URL/go" GOFLAGS=-mod=mod
if [ -n "${AIRLOCK_IDENTITY:-}" ]; then
  printf 'machine %s login %s password x\n' "${AIRLOCK_URL#https://}" "$AIRLOCK_IDENTITY" > "$HOME/.netrc"
fi
cd "$(mktemp -d)"
go mod init example.test/e2e >/dev/null 2>&1
go get "$PKG@$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(go list -m -f '{{.Version}}' "$PKG")"
