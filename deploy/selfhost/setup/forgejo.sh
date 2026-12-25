#!/bin/sh
# Forgejo's first admin account and its runner's registration (the
# forgejo profile). Run by compose.yaml's forgejo-setup service, in
# Forgejo's image, as its user, once Forgejo is up; safe to run again.
set -eu
# The image says where its configuration and data are.
forgejo() { command forgejo --config "$GITEA_APP_INI" --work-path "$GITEA_WORK_DIR" "$@"; }

if [ ! -s /secrets/forgejo-admin-password ]; then
  umask 077
  pw=$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | cut -c1-24)
  forgejo admin user create --admin --username forgejo-admin --email forgejo-admin@airlock.invalid \
    --password "$pw" --must-change-password=false
  printf '%s\n' "$pw" >/secrets/forgejo-admin-password.tmp
  mv /secrets/forgejo-admin-password.tmp /secrets/forgejo-admin-password
  chmod 0400 /secrets/forgejo-admin-password
  echo "forgejo-setup: created forgejo-admin; the password is in secrets/forgejo-admin-password"
fi

# A global runner, known by the shared secret it starts with
# (setup/runner.sh). Idempotent: it updates the labels.
forgejo forgejo-cli actions register --name airlock-runner --secret-file /secrets/runner-secret --labels "$RUNNER_LABELS"
echo "forgejo-setup: runner airlock-runner registered ($RUNNER_LABELS)"
