#!/bin/sh
# Install $PKG@$VERSION with npm through the edge at $AIRLOCK_URL, naming
# $AIRLOCK_IDENTITY (none if empty); print the installed version.
# Configuration as in DESIGN §5.2.
set -eu
cd "$(mktemp -d)"
npm init -y >/dev/null
echo "registry=$AIRLOCK_URL/npm/" > .npmrc
if [ -n "${AIRLOCK_IDENTITY:-}" ]; then
  echo "//${AIRLOCK_URL#https://}/npm/:_authToken=$AIRLOCK_IDENTITY" >> .npmrc
fi
npm install --no-audit --no-fund "$PKG@$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(node -p "require('$PKG/package.json').version")"
