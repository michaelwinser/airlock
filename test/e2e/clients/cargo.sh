#!/bin/sh
# Fetch crate $PKG =$VERSION with crates.io replaced by the edge at
# $AIRLOCK_URL/cargo/, naming $AIRLOCK_IDENTITY as the registry token (none
# if empty); print the locked version. Configuration as in DESIGN §5.2.
set -eu
cd "$(mktemp -d)"
cargo new --quiet --lib e2e
cd e2e
mkdir -p .cargo
cat > .cargo/config.toml <<CONFIG
[source.crates-io]
replace-with = "airlock"

[source.airlock]
registry = "sparse+$AIRLOCK_URL/cargo/"

[registries.airlock]
index = "sparse+$AIRLOCK_URL/cargo/"

[registry]
global-credential-providers = ["cargo:token"]
CONFIG
if [ -n "${AIRLOCK_IDENTITY:-}" ]; then
  export CARGO_REGISTRIES_AIRLOCK_TOKEN="$AIRLOCK_IDENTITY"
fi
printf '%s = "=%s"\n' "$PKG" "$VERSION" >> Cargo.toml
cargo fetch >&2
v=$(awk -v want="name = \"$PKG\"" '$0 == want { getline; gsub(/version = |"/, ""); print; exit }' Cargo.lock)
echo "AIRLOCK_E2E_INSTALLED=$v"
