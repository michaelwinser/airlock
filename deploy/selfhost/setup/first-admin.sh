#!/bin/sh
# Writes the users file with one account, admin, and a random password in
# secrets/admin-password, if there is no users file yet. Run by
# compose.yaml's `first-admin` service in the control plane's image (it
# needs airlockctl to hash the password). Add real accounts to
# config/users.yaml afterwards; the control plane reloads it by itself.
set -eu
U=/data/config/users.yaml
[ -s "$U" ] && exit 0
umask 077
pw=$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | cut -c1-24)
hash=$(printf '%s\n' "$pw" | airlockctl auth hash-password)
printf '%s\n' "$pw" >/data/secrets/admin-password.tmp
mv /data/secrets/admin-password.tmp /data/secrets/admin-password
cat >"$U.tmp" <<YAML
# People who may sign in to Airlock (auth.users_file, docs/configuration.md).
# Hash a password with: airlock.sh ctl auth hash-password
# Roles: viewer, developer, policy-admin, approver:<group>, admin.
users:
  - name: admin
    password_hash: "$hash"
    roles: [admin]
YAML
mv "$U.tmp" "$U"
chown 1000:1000 "$U" /data/secrets/admin-password
chmod 0400 /data/secrets/admin-password
echo "first-admin: created config/users.yaml; admin's password is in secrets/admin-password"
