#!/bin/sh
# Bootstraps a fresh Dependency-Track for the nightly check (ADR-0018):
# sets the admin password, gives the Automation team the permissions
# Airlock needs (and VULNERABILITY_ANALYSIS, for the test's analysis), and
# prints a new API key of that team. Usage: bootstrap.sh URL PASSWORD
set -eu
DT=${1:?usage: bootstrap.sh URL PASSWORD}
PW=${2:?usage: bootstrap.sh URL PASSWORD}
for i in $(seq 1 90); do
  curl -sf -o /dev/null "$DT/api/version" && break
  sleep 2
done
curl -s -o /dev/null -X POST "$DT/api/v1/user/forceChangePassword" \
  --data-urlencode username=admin --data-urlencode password=admin \
  --data-urlencode "newPassword=$PW" --data-urlencode "confirmPassword=$PW"
JWT=$(curl -sf -X POST "$DT/api/v1/user/login" --data-urlencode username=admin --data-urlencode "password=$PW")
TEAM=$(curl -sf -H "Authorization: Bearer $JWT" "$DT/api/v1/team" | jq -r '.[] | select(.name=="Automation") | .uuid')
for p in BOM_UPLOAD PROJECT_CREATION_UPLOAD VIEW_PORTFOLIO VIEW_VULNERABILITY VULNERABILITY_ANALYSIS; do
  curl -s -o /dev/null -X POST -H "Authorization: Bearer $JWT" "$DT/api/v1/permission/$p/team/$TEAM"
done
curl -sf -X PUT -H "Authorization: Bearer $JWT" "$DT/api/v1/team/$TEAM/key" | jq -r .key
