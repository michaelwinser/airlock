#!/bin/sh
# Install $PKG@$VERSION with npm from $AIRLOCK_URL; print the installed version.
set -eu
cd "$(mktemp -d)"
npm init -y >/dev/null
npm install --no-audit --no-fund --registry "$AIRLOCK_URL/npm/" "$PKG@$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(node -p "require('$PKG/package.json').version")"
