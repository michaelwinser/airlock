-- Datasets, read a page at a time in key order (keyset pagination), so an
-- export of any size holds one page in memory.

-- name: UsagePage :many
-- One row per project and version it used, as /v1/projects/{p}/usage.
SELECT s.project_id, p.path AS project, v.purl, v.ecosystem, v.version, s.version_id,
       s.first_seen, s.last_seen, s.build_count, b.name AS last_build
FROM ledger.pv_usage_summary s
JOIN identity.pv_projects p ON p.id = s.project_id
JOIN catalog.pv_versions v ON v.id = s.version_id
LEFT JOIN identity.pv_builds b ON b.id = s.last_build_id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id))
  AND (s.project_id, s.version_id) > (@after_project::uuid, @after_version::bigint)
ORDER BY s.project_id, s.version_id
LIMIT @lim;

-- name: EventsPage :many
-- Every fetch in the hot ledger within [since, until), in primary-key
-- order (event IDs are ULIDs, so roughly time order).
SELECT e.id, e.at, e.identity, p.path AS project, b.name AS build, e.ecosystem, e.kind, e.purl, e.version,
       e.filename, e.status, e.cache, e.bytes, e.duration_ms, e.request_id
FROM ledger.pv_usage_events e
LEFT JOIN identity.pv_projects p ON p.id = e.project_id
LEFT JOIN identity.pv_builds b ON b.id = e.build_id
WHERE e.at >= @since AND e.at < @until
  AND (sqlc.narg(project_id)::uuid IS NULL OR e.project_id = sqlc.narg(project_id))
  AND (e.id, e.at) > (@after_id::uuid, @after_at::timestamptz)
ORDER BY e.id, e.at
LIMIT @lim;
