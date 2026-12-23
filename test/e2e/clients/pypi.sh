#!/bin/sh
# Install $PKG==$VERSION with pip from $AIRLOCK_URL; print the installed version.
set -eu
host=$(echo "$AIRLOCK_URL" | sed -E 's#^https?://([^:/]+).*#\1#')
pip install --quiet --disable-pip-version-check --root-user-action=ignore --no-cache-dir \
  --index-url "$AIRLOCK_URL/pypi/simple/" --trusted-host "$host" "$PKG==$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(python -c "import importlib.metadata as m; print(m.version('$PKG'))")"
