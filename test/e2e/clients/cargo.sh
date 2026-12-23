#!/bin/sh
# Fetch crate $PKG =$VERSION with crates.io replaced by $AIRLOCK_URL/cargo/;
# print the locked version.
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
CONFIG
printf '%s = "=%s"\n' "$PKG" "$VERSION" >> Cargo.toml
cargo fetch >&2
v=$(awk -v want="name = \"$PKG\"" '$0 == want { getline; gsub(/version = |"/, ""); print; exit }' Cargo.lock)
echo "AIRLOCK_E2E_INSTALLED=$v"
