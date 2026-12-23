#!/bin/sh
# Fetch module $PKG@$VERSION, configured by airlockctl ci env (GOPROXY with
# no ",direct", and a netrc naming the identity); print the resolved version.
set -eu
AIRLOCK_ECOSYSTEM=go
# shellcheck source=test/e2e/clients/airlock-env.sh
. /clients/airlock-env.sh
cd "$(mktemp -d)"
go mod init example.test/e2e >/dev/null 2>&1
go get "$PKG@$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(go list -m -f '{{.Version}}' "$PKG")"
