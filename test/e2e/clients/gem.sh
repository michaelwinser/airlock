#!/bin/sh
# Install gem $PKG $VERSION with Bundler from $AIRLOCK_URL/gem; print the
# installed version.
set -eu
cd "$(mktemp -d)"
printf 'source "%s/gem"\ngem "%s", "%s"\n' "$AIRLOCK_URL" "$PKG" "$VERSION" > Gemfile
bundle install >&2
echo "AIRLOCK_E2E_INSTALLED=$(bundle exec ruby -e "puts Gem.loaded_specs['$PKG'].version")"
