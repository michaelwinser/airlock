# shellcheck shell=sh
# Sourced by the client scripts. Configures $AIRLOCK_ECOSYSTEM the way a CI job
# does, with `airlockctl ci env` (docs/ci.md), naming $AIRLOCK_IDENTITY
# (<project>[~<build>]), or no one if it is empty. airlockctl reads
# AIRLOCK_URL and AIRLOCK_CA_FILE from the environment.
if [ -n "${AIRLOCK_IDENTITY:-}" ]; then
  set -- --project "${AIRLOCK_IDENTITY%%~*}"
  case $AIRLOCK_IDENTITY in
    *~*) set -- "$@" --build "${AIRLOCK_IDENTITY#*~}" ;;
  esac
else
  set -- --anonymous
fi
# Read the default dotenv output literally, line by line, as a Forgejo or
# GitHub runner reads $GITHUB_ENV (deploy/examples/forgejo-actions).
env_file=$(mktemp)
airlockctl ci env --ecosystems "$AIRLOCK_ECOSYSTEM" "$@" > "$env_file"
while IFS= read -r line; do
  export "${line%%=*}=${line#*=}"
done < "$env_file"
rm -f "$env_file"
