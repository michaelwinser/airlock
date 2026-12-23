#!/bin/sh
# Install $PKG==$VERSION with pip, configured by airlockctl ci env (an
# index URL naming the identity); print the installed version.
set -eu
AIRLOCK_ECOSYSTEM=pypi
# shellcheck source=test/e2e/clients/airlock-env.sh
. /clients/airlock-env.sh
pip install --quiet --disable-pip-version-check --root-user-action=ignore --no-cache-dir \
  --no-input "$PKG==$VERSION" >&2
echo "AIRLOCK_E2E_INSTALLED=$(python -c "import importlib.metadata as m; print(m.version('$PKG'))")"
