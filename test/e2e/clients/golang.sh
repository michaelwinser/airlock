#!/bin/sh
# Fetch module $PKG@$VERSION through GOPROXY=$AIRLOCK_URL/go (no ",direct",
# so nothing bypasses the proxy); print the resolved version.
set -eu
export GOPROXY="$AIRLOCK_URL/go" GOFLAGS=-mod=mod
cd "$(mktemp -d)"
go mod init example.test/e2e >/dev/null 2>&1
go get "$PKG@$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(go list -m -f '{{.Version}}' "$PKG")"
