#!/bin/sh
# Install $PKG@$VERSION with npm, configured by airlockctl ci env (no
# .npmrc in the project); print the installed version.
set -eu
AIRLOCK_ECOSYSTEM=npm
# shellcheck source=test/e2e/clients/airlock-env.sh
. /clients/airlock-env.sh
# No update check (of /npm/npm): it races each command and is abandoned
# mid-request when the command finishes first.
export NPM_CONFIG_UPDATE_NOTIFIER=false
cd "$(mktemp -d)"
npm init -y >/dev/null
npm install --no-audit --no-fund "$PKG@$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(node -p "require('$PKG/package.json').version")"
