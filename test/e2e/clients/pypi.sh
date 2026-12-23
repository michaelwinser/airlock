#!/bin/sh
# Install $PKG==$VERSION with pip through the edge at $AIRLOCK_URL, naming
# $AIRLOCK_IDENTITY (none if empty); print the installed version.
# Configuration as in DESIGN §5.2.
set -eu
index="$AIRLOCK_URL/pypi/simple/"
if [ -n "${AIRLOCK_IDENTITY:-}" ]; then
  user=$(printf %s "$AIRLOCK_IDENTITY" | sed 's#/#%2F#g')
  index="https://$user:x@${AIRLOCK_URL#https://}/pypi/simple/"
fi
pip install --quiet --disable-pip-version-check --root-user-action=ignore --no-cache-dir \
  --no-input --index-url "$index" "$PKG==$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(python -c "import importlib.metadata as m; print(m.version('$PKG'))")"
