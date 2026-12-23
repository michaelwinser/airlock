#!/bin/sh
# Fetch crate $PKG =$VERSION, configured by airlockctl ci env (crates.io
# replaced in $CARGO_HOME/config.toml, the identity as the registry token);
# the project itself has no .cargo/config.toml. Print the locked version.
set -eu
AIRLOCK_ECOSYSTEM=cargo
# shellcheck source=test/e2e/clients/airlock-env.sh
. /clients/airlock-env.sh
cd "$(mktemp -d)"
cargo new --quiet --lib e2e
cd e2e
printf '%s = "=%s"\n' "$PKG" "$VERSION" >> Cargo.toml
cargo fetch >&2
v=$(awk -v want="name = \"$PKG\"" '$0 == want { getline; gsub(/version = |"/, ""); print; exit }' Cargo.lock)
echo "AIRLOCK_E2E_INSTALLED=$v"
