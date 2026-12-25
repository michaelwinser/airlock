#!/bin/sh
# Creates the deployment's directories and secrets under /data, once:
# anything that exists is kept. Run by compose.yaml's `setup` service as
# root in an Alpine container; safe to run again. It renews the control
# plane's internal certificate when it has less than 30 days left.
set -eu
apk add --no-cache -q openssl >/dev/null

D=/data
S=$D/secrets
mkdir -p "$S" "$D/config" "$D/postgres" "$D/engine" "$D/cp-storage" "$D/edge" "$D/edge-log" "$D/backups" "$D/forgejo" "$D/runner"
# The Airlock and engine images run as uid 1000; PostgreSQL's image sets
# up its own directory.
# backups/ stays with whoever runs airlock.sh backup.
chown 1000:1000 "$D/config" "$D/engine" "$D/cp-storage" "$D/edge" "$D/edge-log" "$D/forgejo" "$D/runner"
# 0711: each container reaches its own files by name; none can list them.
chmod 0711 "$S"
chown 1000:1000 "$S"

# secret NAME CMD...: write CMD's output to NAME if it is missing.
secret() {
  name=$1
  shift
  [ -s "$S/$name" ] && return 0
  umask 077
  "$@" >"$S/$name.tmp"
  mv "$S/$name.tmp" "$S/$name"
  echo "setup: created secrets/$name"
}
token() { openssl rand -hex 32; }
secret admin-token token
secret db-password token
# Forgejo (the forgejo profile): its own secrets, and the one its runner
# registers with (40 hex characters, forgejo-cli actions register).
secret forgejo-secret-key token
secret forgejo-internal-token token
runner_secret() { openssl rand -hex 20 | tr -d '\n'; } # Read as exactly 40 characters.
secret runner-secret runner_secret

# The snapshot signing key pair: the control plane signs what edges
# enforce (ARCH-SEC-4). Losing it means edges refuse snapshots until they
# have the new public key.
secret snapshot-signing.key openssl genpkey -algorithm ed25519
secret snapshot-signing.pub openssl pkey -in "$S/snapshot-signing.key" -pubout

# The internal CA, and the control plane's certificate: the edge reaches
# the control plane over TLS inside the stack (its token crosses that
# link). The reverse proxy reaches it the same way.
secret ca.key openssl genpkey -algorithm ed25519
if [ ! -s "$S/ca.crt" ]; then
  openssl req -x509 -new -key "$S/ca.key" -days 3650 -subj "/CN=Airlock self-host CA" \
    -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$S/ca.crt"
  echo "setup: created secrets/ca.crt"
fi
sans="DNS:cp,DNS:localhost,IP:127.0.0.1"
for h in $(echo "${AIRLOCK_CP_CERT_HOSTS:-}" | tr ',' ' '); do
  case $h in
  *[!0-9.:]*) sans="$sans,DNS:$h" ;;
  *) sans="$sans,IP:$h" ;;
  esac
done
if [ ! -s "$S/cp.crt" ] || ! openssl x509 -in "$S/cp.crt" -noout -checkend 2592000 >/dev/null ||
  [ "$(cat "$S/cp.sans" 2>/dev/null)" != "$sans" ]; then
  [ -s "$S/cp.key" ] || openssl genpkey -algorithm ed25519 -out "$S/cp.key"
  openssl req -new -key "$S/cp.key" -subj "/CN=cp" -out "$S/cp.csr"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$sans" >"$S/cp.ext"
  openssl x509 -req -in "$S/cp.csr" -CA "$S/ca.crt" -CAkey "$S/ca.key" -CAcreateserial -days 825 -extfile "$S/cp.ext" -out "$S/cp.crt" 2>/dev/null
  printf '%s' "$sans" >"$S/cp.sans"
  rm -f "$S/cp.csr" "$S/cp.ext"
  echo "setup: issued the control plane's certificate for $sans"
fi

# Secrets are read by the Airlock and engine containers (uid 1000).
# PostgreSQL's image reads its password as its own user (uid 70), so it
# gets a copy of its own.
cp "$S/db-password" "$S/db-password.postgres"
chown 1000:1000 "$S"/*
chown 70:70 "$S/db-password.postgres"
chmod 0400 "$S"/*
chmod 0444 "$S/ca.crt" "$S/snapshot-signing.pub"
