#!/bin/sh
# Install gem $PKG $VERSION with Bundler, configured by airlockctl ci env (a
# mirror of rubygems.org, with credentials). The Gemfile names rubygems.org,
# as real ones do. Print the installed version.
set -eu
AIRLOCK_ECOSYSTEM=gem
# shellcheck source=test/e2e/clients/airlock-env.sh
. /clients/airlock-env.sh
cd "$(mktemp -d)"
printf 'source "https://rubygems.org"\ngem "%s", "%s"\n' "$PKG" "$VERSION" > Gemfile
bundle install >&2
echo "AIRLOCK_E2E_INSTALLED=$(bundle exec ruby -e "puts Gem.loaded_specs['$PKG'].version")"
