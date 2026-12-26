#!/usr/bin/env bash
# Runs the self-hosted Airlock (README.md). Settings are in .env here, or
# in the file AIRLOCK_ENV_FILE names.
#
#   ./airlock.sh up                 build the images from this checkout and start
#   ./airlock.sh down               stop, keeping everything in AIRLOCK_DATA
#   ./airlock.sh status             the containers, and airlockctl status
#   ./airlock.sh logs [SERVICE]     follow the logs
#   ./airlock.sh ctl ARGS...        airlockctl as the admin, inside the stack
#   ./airlock.sh backup             dump both databases into AIRLOCK_DATA/backups
#   ./airlock.sh upgrade REF        check out REF (a tag or commit), rebuild, restart
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
cd "$here"
env_file=${AIRLOCK_ENV_FILE:-$here/.env}
[[ -f $env_file ]] || { echo "airlock.sh: no $env_file; copy .env.example to .env and edit it" >&2; exit 2; }
ENGINE_IMAGE=$(grep -o 'ghcr[^ ]*' "$repo/third_party/engine/VERSION" | head -1)
AIRLOCK_VERSION=$(git -C "$repo" describe --tags --always --dirty 2>/dev/null || echo selfhost)
AIRLOCK_COMMIT=$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)
export ENGINE_IMAGE AIRLOCK_VERSION AIRLOCK_COMMIT
# shellcheck disable=SC2206 # AIRLOCK_COMPOSE_FILES is a list of -f options.
compose=(docker compose --project-directory "$here" --env-file "$env_file" ${AIRLOCK_COMPOSE_FILES:-})
setting() { sed -n "s/^$1=//p" "$env_file" | tail -1; }
data=$(setting AIRLOCK_DATA)

# shellcheck disable=SC2016 # Expanded inside the container.
ctl() { "${compose[@]}" exec -T cp sh -c 'AIRLOCK_TOKEN=$(cat /secrets/admin-token) AIRLOCK_SERVER=https://localhost:8444 AIRLOCK_CA_FILE=/secrets/ca.crt exec airlockctl "$@"' _ "$@"; }

case ${1:-} in
up)
  # The directories exist before any container mounts them, or Docker
  # would create empty ones in their place (setup/secrets.sh fills them).
  mkdir -p "$data"/{secrets,config,postgres,engine,cp-storage,edge,edge-log,backups,runner,forgejo}
  "${compose[@]}" build
  "${compose[@]}" up -d --wait
  echo
  echo "Airlock is up."
  if [[ -s $data/secrets/admin-password ]]; then
    echo "Sign in at $(setting AIRLOCK_CP_URL)/ui/ as admin; the password is in $data/secrets/admin-password."
  fi
  ;;
down) "${compose[@]}" down ;;
status)
  "${compose[@]}" ps
  ctl status
  ;;
logs)
  shift
  "${compose[@]}" logs -f "$@"
  ;;
ctl)
  shift
  ctl "$@"
  ;;
backup)
  dir=backups/$(date -u +%Y%m%dT%H%M%SZ)
  mkdir -p "$data/$dir"
  dbs=$("${compose[@]}" exec -T postgres psql -U airlock -d engine -tAc "SELECT datname FROM pg_database WHERE datname IN ('airlock', 'engine', 'forgejo')" | tr -d '\r')
  for db in $dbs; do
    "${compose[@]}" exec -T postgres pg_dump -U airlock -d "$db" -Fc >"$data/$dir/$db.dump"
  done
  echo "backup: $data/$dir ($(echo "$dbs" | sed 's/$/.dump/' | paste -sd, -))"
  ;;
upgrade)
  ref=${2:?usage: airlock.sh upgrade REF}
  [[ -z $(git -C "$repo" status --porcelain --untracked-files=no) ]] || { echo "airlock.sh: the checkout has local changes" >&2; exit 2; }
  "$0" backup
  git -C "$repo" fetch --tags -q origin
  git -C "$repo" -c advice.detachedHead=false checkout -q "$ref"
  exec "$0" up
  ;;
*)
  sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
  ;;
esac
