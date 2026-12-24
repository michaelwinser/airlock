-- Bulk statements take parallel arrays, one element per row, so that a
-- batch of events is one round trip. Several unnest calls in one select
-- list are zipped by PostgreSQL. Callers pre-aggregate rollup rows, so no
-- statement touches a row twice, and sort them, so that concurrent
-- batches lock rows in the same order.

-- name: InsertEvents :many
-- Returns the events that were new: the rest are redeliveries.
INSERT INTO ledger.usage_events (
    id, at, received_at, edge_id, identity, project_id, build_id, ecosystem, kind,
    purl, version, version_id, filename, status, cache, bytes, duration_ms,
    source_ip, user_agent, request_id)
SELECT e.id, e.at, sqlc.arg(received_at)::timestamptz, sqlc.arg(edge_id)::uuid, e.identity, e.project_id, e.build_id,
    e.ecosystem, e.kind, e.purl, e.version, NULLIF(e.version_id, 0), e.filename, e.status, e.cache, e.bytes,
    e.duration_ms, NULLIF(e.source_ip, '')::inet, e.user_agent, e.request_id
FROM (SELECT
    unnest(sqlc.arg(ids)::uuid[]) AS id,
    unnest(sqlc.arg(ats)::timestamptz[]) AS at,
    unnest(sqlc.arg(identities)::text[]) AS identity,
    unnest(sqlc.arg(project_ids)::uuid[]) AS project_id,
    unnest(sqlc.arg(build_ids)::uuid[]) AS build_id,
    unnest(sqlc.arg(ecosystems)::text[]) AS ecosystem,
    unnest(sqlc.arg(kinds)::text[]) AS kind,
    unnest(sqlc.arg(purls)::text[]) AS purl,
    unnest(sqlc.arg(versions)::text[]) AS version,
    unnest(sqlc.arg(version_ids)::bigint[]) AS version_id, -- 0 for none
    unnest(sqlc.arg(filenames)::text[]) AS filename,
    unnest(sqlc.arg(statuses)::integer[]) AS status,
    unnest(sqlc.arg(caches)::text[]) AS cache,
    unnest(sqlc.arg(byte_counts)::bigint[]) AS bytes,
    unnest(sqlc.arg(durations)::bigint[]) AS duration_ms,
    unnest(sqlc.arg(source_ips)::text[]) AS source_ip,
    unnest(sqlc.arg(user_agents)::text[]) AS user_agent,
    unnest(sqlc.arg(request_ids)::text[]) AS request_id
) AS e
ON CONFLICT (id, at) DO NOTHING
RETURNING id;

-- name: AddDaily :exec
INSERT INTO ledger.usage_daily (day, project_id, version_id, count, bytes)
SELECT unnest(sqlc.arg(days)::date[]), unnest(sqlc.arg(project_ids)::uuid[]), unnest(sqlc.arg(version_ids)::bigint[]),
       unnest(sqlc.arg(counts)::bigint[]), unnest(sqlc.arg(byte_counts)::bigint[])
ON CONFLICT (day, project_id, version_id) DO UPDATE SET
    count = ledger.usage_daily.count + EXCLUDED.count,
    bytes = ledger.usage_daily.bytes + EXCLUDED.bytes;

-- name: AddSummary :exec
INSERT INTO ledger.usage_summary (project_id, version_id, first_seen, last_seen, build_count, last_build_id)
SELECT unnest(sqlc.arg(project_ids)::uuid[]), unnest(sqlc.arg(version_ids)::bigint[]),
       unnest(sqlc.arg(firsts)::timestamptz[]), unnest(sqlc.arg(lasts)::timestamptz[]),
       unnest(sqlc.arg(new_builds)::bigint[]), unnest(sqlc.arg(last_build_ids)::uuid[])
ON CONFLICT (project_id, version_id) DO UPDATE SET
    first_seen = least(ledger.usage_summary.first_seen, EXCLUDED.first_seen),
    last_seen = greatest(ledger.usage_summary.last_seen, EXCLUDED.last_seen),
    build_count = ledger.usage_summary.build_count + EXCLUDED.build_count,
    last_build_id = CASE
        WHEN EXCLUDED.last_build_id IS NOT NULL AND EXCLUDED.last_seen >= ledger.usage_summary.last_seen
        THEN EXCLUDED.last_build_id ELSE ledger.usage_summary.last_build_id END;

-- name: EnsureManifests :exec
-- Creates empty manifests for new builds, so that LockManifests has a row
-- to lock for every build even when two batches see a build first.
INSERT INTO ledger.build_manifests (build_id, project_id, version_ids, first_at, last_at)
SELECT m.b, m.p, '{}', m.a, m.a
FROM (SELECT unnest(sqlc.arg(build_ids)::uuid[]) AS b, unnest(sqlc.arg(project_ids)::uuid[]) AS p,
             unnest(sqlc.arg(ats)::timestamptz[]) AS a) AS m
ON CONFLICT (build_id) DO NOTHING;

-- name: LockManifests :many
SELECT build_id, version_ids FROM ledger.build_manifests
WHERE build_id = ANY(sqlc.arg(build_ids)::uuid[])
ORDER BY build_id
FOR UPDATE;

-- name: UpdateManifest :batchexec
UPDATE ledger.build_manifests SET
    version_ids = sqlc.arg(version_ids)::bigint[],
    first_at = least(first_at, sqlc.arg(first_at)::timestamptz),
    last_at = greatest(last_at, sqlc.arg(last_at)::timestamptz)
WHERE build_id = sqlc.arg(build_id)::uuid;

-- Reads use keyset pages (ARCH-API-8), newest first: the cursor is the
-- last row's sort key.

-- name: UsersOfVersions :many
SELECT project_id, version_id, first_seen, last_seen, build_count, last_build_id
FROM ledger.usage_summary
WHERE version_id = ANY(sqlc.arg(version_ids)::bigint[])
  AND (sqlc.arg(first_page)::bool OR (last_seen, project_id, version_id) <
       (sqlc.arg(after_seen)::timestamptz, sqlc.arg(after_project)::uuid, sqlc.arg(after_version)::bigint))
ORDER BY last_seen DESC, project_id DESC, version_id DESC
LIMIT sqlc.arg(max_rows);

-- name: UsageOfProject :many
SELECT project_id, version_id, first_seen, last_seen, build_count, last_build_id
FROM ledger.usage_summary
WHERE project_id = sqlc.arg(project_id)
  AND (sqlc.arg(first_page)::bool OR (last_seen, project_id, version_id) <
       (sqlc.arg(after_seen)::timestamptz, sqlc.arg(after_project)::uuid, sqlc.arg(after_version)::bigint))
ORDER BY last_seen DESC, project_id DESC, version_id DESC
LIMIT sqlc.arg(max_rows);

-- name: BuildsOfProject :many
SELECT build_id, project_id, cardinality(version_ids)::bigint AS versions, first_at, last_at
FROM ledger.build_manifests
WHERE project_id = sqlc.arg(project_id)
  AND (sqlc.arg(first_page)::bool OR (last_at, build_id) < (sqlc.arg(after_at)::timestamptz, sqlc.arg(after_build)::uuid))
ORDER BY last_at DESC, build_id DESC
LIMIT sqlc.arg(max_rows);

-- name: Manifest :one
SELECT build_id, project_id, version_ids, first_at, last_at FROM ledger.build_manifests WHERE build_id = $1;

-- name: LockProjects :exec
-- Serializes network checks per project, so two batches cannot both take
-- a project's first network as its baseline. Callers pass sorted IDs.
SELECT pg_advisory_xact_lock(hashtextextended('ledger.networks:' || p::text, 0))
FROM unnest(sqlc.arg(project_ids)::uuid[]) AS p;

-- name: KnownProjects :many
-- The projects among project_ids already seen from some network.
SELECT DISTINCT project_id FROM ledger.project_networks
WHERE project_id = ANY(sqlc.arg(project_ids)::uuid[]);

-- name: UpsertNetworks :many
-- Records each (project, network), returning the ones that are new.
INSERT INTO ledger.project_networks AS n (project_id, network, first_seen, last_seen)
SELECT v.p, v.n, v.f, v.l
FROM (SELECT unnest(sqlc.arg(project_ids)::uuid[]) AS p, unnest(sqlc.arg(networks)::cidr[]) AS n,
             unnest(sqlc.arg(firsts)::timestamptz[]) AS f, unnest(sqlc.arg(lasts)::timestamptz[]) AS l) AS v
ON CONFLICT (project_id, network) DO UPDATE SET
    first_seen = least(n.first_seen, excluded.first_seen),
    last_seen = greatest(n.last_seen, excluded.last_seen)
RETURNING project_id, network, (xmax = 0)::boolean AS inserted;

-- name: InsertAnomalies :exec
INSERT INTO ledger.anomalies (id, kind, project_id, network, identity, source_ip, at, detected_at)
SELECT v.i, 'new_network', v.p, v.n, v.who, v.ip, v.a, sqlc.arg(detected_at)::timestamptz
FROM (SELECT unnest(sqlc.arg(ids)::uuid[]) AS i, unnest(sqlc.arg(project_ids)::uuid[]) AS p,
             unnest(sqlc.arg(networks)::cidr[]) AS n, unnest(sqlc.arg(identities)::text[]) AS who,
             unnest(sqlc.arg(source_ips)::inet[]) AS ip, unnest(sqlc.arg(ats)::timestamptz[]) AS a) AS v
ON CONFLICT DO NOTHING;

-- name: Anomalies :many
-- Newest first, keyset after (after_at, after_id) unless first_page;
-- one project's when project_id is set.
SELECT * FROM ledger.anomalies
WHERE (NOT sqlc.arg(any_project)::boolean OR project_id = sqlc.arg(project_id)::uuid)
  AND (sqlc.arg(first_page)::boolean OR (detected_at, id) < (sqlc.arg(after_at)::timestamptz, sqlc.arg(after_id)::uuid))
ORDER BY detected_at DESC, id DESC
LIMIT sqlc.arg(max_rows);

-- name: BuildFirstFetches :many
-- When the build first fetched each version, from the raw events (hot
-- tier only). The manifest's times bound the scan to the build's span.
SELECT version_id::bigint AS version_id, min(at)::timestamptz AS first_at
FROM ledger.usage_events
WHERE project_id = sqlc.arg(project_id) AND build_id = sqlc.arg(build_id)
  AND at >= sqlc.arg(since)::timestamptz AND at <= sqlc.arg(until)::timestamptz
  AND kind = 'artifact' AND status BETWEEN 200 AND 299 AND version_id IS NOT NULL
GROUP BY version_id;

-- name: ProjectVersionsBetween :many
-- The versions a project used on the days from since to until, with when
-- it first used each at all.
SELECT d.version_id, min(s.first_seen)::timestamptz AS first_seen
FROM ledger.usage_daily d
JOIN ledger.usage_summary s ON s.project_id = d.project_id AND s.version_id = d.version_id
WHERE d.project_id = sqlc.arg(project_id) AND d.day BETWEEN sqlc.arg(since)::date AND sqlc.arg(until)::date
GROUP BY d.version_id
ORDER BY d.version_id;

-- name: AddDeclaredPart :one
-- Records a part of a declared file; no row when the part was already
-- recorded.
INSERT INTO ledger.declared_files AS f (build_id, sha256, project_id, file, ecosystem, bytes, parts, parts_seen, declared_at, received_at)
VALUES (sqlc.arg(build_id), sqlc.arg(sha256), sqlc.arg(project_id), sqlc.arg(file), sqlc.arg(ecosystem), sqlc.arg(bytes),
        sqlc.arg(parts), ARRAY[sqlc.arg(part)::integer], sqlc.arg(declared_at), sqlc.arg(received_at))
ON CONFLICT (build_id, sha256) DO UPDATE
SET parts_seen = f.parts_seen || excluded.parts_seen,
    declared_at = least(f.declared_at, excluded.declared_at)
WHERE NOT (excluded.parts_seen[1] = ANY(f.parts_seen))
RETURNING f.parts;

-- name: AddDeclaredComponents :exec
INSERT INTO ledger.declared_components (build_id, sha256, version_id, scope)
SELECT sqlc.arg(build_id)::uuid, sqlc.arg(sha256)::text, unnest(sqlc.arg(version_ids)::bigint[]), unnest(sqlc.arg(scopes)::text[])
ON CONFLICT DO NOTHING;

-- name: DeclaredFiles :many
SELECT sha256, file, ecosystem, bytes, parts, cardinality(parts_seen)::integer AS parts_received, declared_at
FROM ledger.declared_files WHERE build_id = $1
ORDER BY declared_at, file;

-- name: DeclaredComponents :many
-- A build's declared versions, with the files that declare each.
SELECT version_id, array_agg(DISTINCT scope ORDER BY scope)::text[] AS scopes
FROM ledger.declared_components WHERE build_id = $1
GROUP BY version_id;

-- name: DeclaredBuild :one
SELECT project_id, min(declared_at)::timestamptz AS first_at, max(declared_at)::timestamptz AS last_at
FROM ledger.declared_files WHERE build_id = $1
GROUP BY project_id;
