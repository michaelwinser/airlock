#!/bin/sh
# Install gem $PKG $VERSION with Bundler from the edge at $AIRLOCK_URL/gem,
# naming $AIRLOCK_IDENTITY (none if empty); print the installed version.
# Configuration as in DESIGN §5.2.
set -eu
cd "$(mktemp -d)"
if [ -n "${AIRLOCK_IDENTITY:-}" ]; then
  user=$(printf %s "$AIRLOCK_IDENTITY" | sed 's#/#%2F#g')
  bundle config set --global "$AIRLOCK_URL/gem/" "$user:x" >/dev/null
fi
printf 'source "%s/gem"\ngem "%s", "%s"\n' "$AIRLOCK_URL" "$PKG" "$VERSION" > Gemfile
bundle install >&2
echo "AIRLOCK_E2E_INSTALLED=$(bundle exec ruby -e "puts Gem.loaded_specs['$PKG'].version")"
