#!/bin/sh
# Starts the Forgejo runner (the forgejo profile), in its image, in
# /data (AIRLOCK_DATA/runner). The first start writes its configuration
# and its registration, from the secret forgejo-setup registered.
set -eu
if [ ! -s config.yaml ]; then
  forgejo-runner generate-config >config.yaml
  # The labels the runner declares: they replace those it was registered
  # with, so they must be set here too (RUNNER_LABELS, comma-separated).
  labels=$(printf '%s' "$RUNNER_LABELS" | sed 's/[^,][^,]*/"&"/g')
  sed -i "s|^  labels: \[\]|  labels: [$labels]|" config.yaml
  # Extra `docker run` options for every job container, if set (the test
  # overlay maps its stand-in proxy's names this way).
  if [ -n "${RUNNER_CONTAINER_OPTIONS:-}" ]; then
    sed -i "s|^  options:.*|  options: $RUNNER_CONTAINER_OPTIONS|" config.yaml
  fi
fi
if [ ! -s .runner ]; then
  # Deprecated in runner 13, still supported; the replacement is a
  # connection in config.yaml (server.connections).
  forgejo-runner create-runner-file --instance http://forgejo:3000 --name airlock-runner \
    --secret "$(cat /secrets/runner-secret)"
fi
exec forgejo-runner daemon --config config.yaml
