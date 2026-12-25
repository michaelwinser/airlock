#!/usr/bin/env bash
# M9a acceptance demo: reports, exports and the ledger archive. Builds in
# two projects fetch packages; the report catalog answers questions about
# them (usage, drift, licenses, the pending queue, exposure, blocked
# fetches); an export downloads the ledger as CSV; airlockctl top shows it
# live; and a month of raw events moves to the Parquet archive and back.
#
#   demo/m9a.sh                 offline, on the fixture registry (what CI runs)
#   DEMO_PAUSE=1 demo/m9a.sh    stop after each step
#
# It deletes and recreates the dev stack's volumes (cache, database, logs).
# M9a runs on the fixture registry whatever DEMO_UPSTREAM says: it
# publishes a release and relies on the fixture advisory.

# shellcheck disable=SC2016 # The bash -c checks read their arguments as $1, $2…
cd "$(dirname "$0")/.."
source demo/lib.sh

# ── Settings you can edit ─────────────────────────────────────────────────
TEAM_A=team-a/checkout
TEAM_B=team-b/payments
PKG=airlock-fixture-hello # a year-old 1.0.0 and a day-old 1.1.0
NEW=2.0.0                 # the release the demo publishes; needs approval
FLAGGED=airlock-fixture-unseen
HISTORY=500 # events the demo writes into a past month, to archive
FIXTURE_PACKAGES=()
PUBLIC_PACKAGES=()
DEMO_UPSTREAM=fixtures
# ──────────────────────────────────────────────────────────────────────────

source demo/stack.sh
stack_init
export AIRLOCK_SERVER=https://localhost:8444 AIRLOCK_CA_FILE=$CA
export AIRLOCK_TOKEN=${AIRLOCK_ADMIN_TOKEN:-dev-admin-token-0123456789abcdef}
export AIRLOCK_LEDGER_HOT=30d # Read by deploy/compose/compose.yaml.
ctl() { bin/airlockctl "$@"; }
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# wait_until LIMIT CMD...: retry CMD every half second for up to LIMIT
# seconds. Returns CMD's last status.
wait_until() {
  local limit=$1 start
  shift
  start=$(date +%s)
  until "$@" >/dev/null 2>&1; do
    [[ $(($(date +%s) - start)) -ge $limit ]] && return 1
    sleep 0.5
  done
}
# fetch IDENTITY PATH: GET PATH through the edge; sets $code.
fetch() {
  code=$(curl -sS --cacert "$CA" -H "Authorization: Bearer $1" -o /dev/null -w '%{http_code}' "$EDGE$2") || code=000
}
tarball() { echo "/npm/$1/-/$1-$2.tgz"; }
sql() { "${compose[@]}" exec -T postgres psql -U airlock -d airlock -tAc "$1" | tr -d ' \r'; }
release() {
  "${compose[@]}" exec -T fixtureregistry wget -q -O - --header "Content-Type: application/json" \
    --post-data "{\"ecosystem\":\"npm\",\"name\":\"$1\",\"version\":\"$2\"}" http://127.0.0.1:8081/_fixture/publish >/dev/null
}
# report NAME [FLAGS]: the report as JSON, one row per line.
report() { ctl report "$@" -o json | tr -d '\n' | sed 's/\],\[/]\n[/g'; }
row() { grep -F -- "$2" <<<"$1" >/dev/null; }

banner "Airlock M9a: reports, exports and the ledger archive"
say "Airlock has recorded every fetch since M2. M9a turns that record into answers, and keeps it affordable. This demo shows that:"
say "  • a report catalog answers questions from one API: usage per project and ecosystem, version drift, licenses in use, the pending queue's age, exposure over time, and blocked fetches"
say "  • any dataset (usage, versions, decisions, findings) exports as CSV or JSON Lines to storage, downloaded with a checksum"
say "  • airlockctl top is a live text dashboard"
say "  • raw events older than ledger.hot move, a month at a time, to the archive as Parquet, checked before PostgreSQL lets go; a month can be loaded back for SQL"

step "Start the stack from nothing"
say "Storage is a directory on this stack (storage.url, file:///var/lib/airlock/storage; S3, GCS and Azure work too). ledger.hot is 30 days here: months that ended longer ago than that move to the archive."
show make reset UPSTREAM=fixtures
show make up UPSTREAM=fixtures
show make build
show ctl ledger retention
check "ledger.hot is 30 days" grep -q "^hot *30d" <<<"$(ctl ledger retention)"

step "The organization's policy"
say "As in M6, without the cooldown: a new major version of $PKG needs the security team's approval, and one flagged package is denied."
show cat demo/m9a/org.yaml
show ctl policy apply demo/m9a/org.yaml
fetch "$TEAM_B~ci-1" "$(tarball "$FLAGGED" 1.0.0)"
wait_until 30 bash -c 'test "$(curl -sS --cacert "$1" -H "Authorization: Bearer $2" -o /dev/null -w "%{http_code}" "$3")" = 403' _ "$CA" "$TEAM_B~ci-1" "$EDGE$(tarball "$FLAGGED" 1.0.0)" || true

step "Two projects build"
say "$TEAM_A installs $PKG 1.0.0 from npm and from PyPI; $TEAM_B installs $PKG 1.1.0 from npm and 1.0.0 from Cargo:"
install npm "$PKG" 1.0.0 "$TEAM_A~ci-1" || true
check "$TEAM_A installed npm $PKG 1.0.0" test "$installed" = 1.0.0
install pypi "$PKG" 1.0.0 "$TEAM_A~ci-1" || true
check "$TEAM_A installed PyPI $PKG 1.0.0" test "$installed" = 1.0.0
install npm "$PKG" 1.1.0 "$TEAM_B~ci-1" || true
check "$TEAM_B installed npm $PKG 1.1.0" test "$installed" = 1.1.0
install cargo "$PKG" 1.0.0 "$TEAM_B~ci-1" || true
check "$TEAM_B installed Cargo $PKG 1.0.0" test "$installed" = 1.0.0
say "$TEAM_B also asks for the flagged $FLAGGED again; then the registry publishes $PKG $NEW and $TEAM_A asks for it before anyone approves it:"
fetch "$TEAM_B~ci-1" "$(tarball "$FLAGGED" 1.0.0)"
check "$FLAGGED is refused (got $code)" test "$code" = 403
release "$PKG" "$NEW"
wait_until 60 bash -c 'bin/airlockctl pending | grep -q "pkg:npm/$1@$2"' _ "$PKG" "$NEW" || true
# The edge refuses it once its snapshot has the decision, within seconds.
wait_until 30 bash -c 'test "$(curl -sS --cacert "$1" -H "Authorization: Bearer $2" -o /dev/null -w "%{http_code}" "$3")" = 403' _ "$CA" "$TEAM_A~ci-2" "$EDGE$(tarball "$PKG" "$NEW")" || true
fetch "$TEAM_A~ci-2" "$(tarball "$PKG" "$NEW")"
check "$PKG $NEW is refused as pending (got $code)" test "$code" = 403

step "The report catalog"
say "Every report is one API call, GET /v1/reports/{name}, returning a typed table, so the CLI, exports and (in M9b) the web UI show them alike:"
show ctl report
check "six reports in the catalog" test "$(ctl report | grep -c -E '^[a-z-]+: ')" = 6
blocked() { report blocked-fetches | grep -F "$1" | grep -F "$2" >/dev/null; }
wait_until 60 blocked "pkg:npm/$PKG" "$NEW" || true # The edge ships events within seconds.

say "Usage per project and ecosystem, the last 30 days:"
show ctl report usage-by-ecosystem
usage=$(report usage-by-ecosystem)
check "$TEAM_A used npm and PyPI" bash -c 'grep -F "[\"$1\",\"npm\"" <<<"$2" && grep -F "[\"$1\",\"pypi\"" <<<"$2"' _ "$TEAM_A" "$usage"
check "$TEAM_B used npm and Cargo" bash -c 'grep -F "[\"$1\",\"npm\"" <<<"$2" && grep -F "[\"$1\",\"cargo\"" <<<"$2"' _ "$TEAM_B" "$usage"

say "Version drift: packages in use in more than one version, or behind their newest release. npm $PKG is used at 1.0.0 and 1.1.0; its newest release is $NEW:"
show ctl report version-drift
check "npm $PKG: 1.0.0 and 1.1.0 in use, $NEW newest, 2 projects behind" \
  row "$(report version-drift)" "[\"pkg:npm/$PKG\",\"npm\",2,[\"1.0.0\",\"1.1.0\"],\"$NEW\",2,2]"

say "Licenses in use, as each registry declares them per version (npm, Cargo and RubyGems do; PyPI and Go do not, so theirs are unknown):"
show ctl report license-inventory
licenses=$(report license-inventory)
check "MIT: npm and Cargo, in both projects" bash -c 'grep -F "[\"MIT\",[\"cargo\",\"npm\"]," <<<"$1" | grep -F ",2]"' _ "$licenses"
check "unknown: PyPI, 1 version" row "$licenses" '["unknown",["pypi"],1,1,1]'

say "The pending queue, oldest first:"
show ctl report pending-age
check "$PKG $NEW is waiting, for approve-majors" row "$(report pending-age)" "\"pkg:npm/$PKG\",\"npm\",\"$NEW\""

say "Blocked fetches, with the version's decision now and the likely reason:"
show ctl report blocked-fetches
blocked_rows=$(report blocked-fetches)
check "$TEAM_B: $FLAGGED refused, denied by deny-flagged" bash -c 'grep -F "\"$1\"" <<<"$3" | grep -E "pkg:npm/$2\",\"1.0.0\",403,[2-9]," | grep -F "\"denied\",[\"org/deny-flagged\"]"' _ "$TEAM_B" "$FLAGGED" "$blocked_rows"
check "$TEAM_A: $PKG $NEW refused, pending approval" bash -c 'grep -F "\"$1\"" <<<"$3" | grep -E "pkg:npm/$2\",\"$4\",403,[1-9]," | grep -F "\"pending\""' _ "$TEAM_A" "$PKG" "$blocked_rows" "$NEW"

say "Exposure over time: per day, open vulnerabilities in versions projects had fetched by then. The fixture registry's advisories affect $PKG 1.0.0 on npm, PyPI and Cargo, which the two projects use:"
exposed() { report exposure --since "$(date -u +%Y-%m-%d)" | grep -E '^\["[0-9-]+",[1-9]' >/dev/null; }
wait_until 90 exposed || true
show ctl report exposure --since "$(date -u -d '-6 days' +%Y-%m-%d 2>/dev/null || date -u -v-6d +%Y-%m-%d)"
check "today: three open findings, in three versions, in both projects" row "$(report exposure --since "$(date -u +%Y-%m-%d)")" ",3,0,3,2,3]"

step "Export the ledger"
say "An export is a job: it streams a dataset to storage and returns links that expire. airlockctl downloads the file and checks its SHA-256:"
say "The events dataset is every fetch in the hot ledger:"
show ctl export create events --download "$WORK"
events=$(sql "SELECT count(*) FROM ledger.usage_events")
rows=$(($(wc -l <"$WORK/events.csv") - 1))
check "events.csv has a row for each of the $events events in the ledger (got $rows)" test "$rows" = "$events"
check "one row per event: the header starts with its ID" grep -q "^id," "$WORK/events.csv"
show head -3 "$WORK/events.csv"

step "airlockctl top"
say "A live text dashboard over the same API; --once prints one frame:"
show ctl top --once
check "top shows the pending version and the blocked fetches" bash -c 'bin/airlockctl top --once | grep -F "oldest pkg:npm/$1@$2" && bin/airlockctl top --once | grep -E "[0-9]+ fetch\(es\) refused"' _ "$PKG" "$NEW"

step "The ledger archive"
month=$(sql "SELECT to_char(date_trunc('month', now()) - interval '3 months', 'YYYY-MM')")
table=${month/-/_}
say "This stack is new, so no month is old enough to move. The demo writes $HISTORY events into $month straight into PostgreSQL, copied from today's, as a stack running since then would have; the API itself refuses events older than ledger.hot. Then it brings the sweep forward (it runs every 6 hours) rather than wait."
sql "CREATE TABLE IF NOT EXISTS ledger.usage_events_$table PARTITION OF ledger.usage_events FOR VALUES FROM ('$month-01') TO (('$month-01'::date + interval '1 month')::date)" >/dev/null
sql "INSERT INTO ledger.usage_events (id, at, received_at, edge_id, identity, project_id, build_id, ecosystem, kind, purl, version, version_id, filename, status, cache, bytes, duration_ms, source_ip, user_agent, request_id)
  SELECT gen_random_uuid(), '$month-01'::date + (n % 27) * interval '1 day' + interval '9 hours', '$month-01'::date + (n % 27) * interval '1 day' + interval '9 hours', edge_id, identity, project_id, build_id, ecosystem, kind, purl, version, version_id, filename, status, cache, bytes, duration_ms, source_ip, user_agent, request_id
  FROM generate_series(1, $HISTORY) n, LATERAL (SELECT * FROM ledger.usage_events WHERE at > now() - interval '1 day' ORDER BY id OFFSET (n % 5) LIMIT 1) e" >/dev/null
check "$month holds $HISTORY events in PostgreSQL" test "$(sql "SELECT count(*) FROM ledger.usage_events_$table")" = "$HISTORY"
ids=$(sql "SELECT md5(string_agg(id::text, ',' ORDER BY id)) FROM ledger.usage_events_$table")
show ctl ledger archive
sql "UPDATE jobs.schedules SET next_at = now() WHERE name = 'ledger.archive'" >/dev/null
archived() { ctl ledger archive | grep -q "^$month "; }
wait_until 90 archived || true
show ctl ledger archive
check "$month is archived: $HISTORY rows" bash -c 'bin/airlockctl ledger archive | grep -E "^$1 +$2 "' _ "$month" "$HISTORY"
check "and its partition is gone from PostgreSQL" test "$(sql "SELECT to_regclass('ledger.usage_events_$table') IS NULL")" = t
key=ledger/usage_events/month=$month/usage_events-$month.parquet
"${compose[@]}" cp "cp:/var/lib/airlock/storage/$key" "$WORK/archive.parquet" >/dev/null 2>&1 || true
say "The file in storage, $key, is plain Parquet: DuckDB, Spark or a warehouse read it in place. Its SHA-256 is the one recorded:"
want=$(ctl ledger archive -o json | tr ',' '\n' | grep -A6 "\"month\":\"$month\"" | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p' | head -1)
got=$( (sha256sum "$WORK/archive.parquet" 2>/dev/null || shasum -a 256 "$WORK/archive.parquet") | cut -d' ' -f1)
show echo "$got"
check "the file's SHA-256 matches the recorded one" test -n "$want" -a "$got" = "$want"
check "it starts and ends with Parquet's magic" bash -c 'test "$(head -c4 "$1")" = PAR1 && test "$(tail -c4 "$1")" = PAR1' _ "$WORK/archive.parquet"

say "Who used what is still answered from the compact tiers, which stay; an investigation that needs the raw events of $month loads it back into a table for a few days:"
show ctl ledger rehydrate "$month" --ttl 2d --wait
check "ledger.rehydrated_$table holds the $HISTORY events" test "$(sql "SELECT count(*) FROM ledger.rehydrated_$table")" = "$HISTORY"
check "the same events: their IDs hash as those archived did" test "$(sql "SELECT md5(string_agg(id::text, ',' ORDER BY id)) FROM ledger.rehydrated_$table")" = "$ids"
show ctl ledger archive

summary M9a
