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

-- name: DecisionsPage :many
-- One row per decided version, in version order; with a project, only
-- the versions it used.
SELECT d.version_id, d.id, v.purl, v.ecosystem, v.version, d.state, d.shadow_state, d.rules, d.updated_at
FROM policy.pv_decisions d
JOIN catalog.pv_versions v ON v.id = d.version_id
WHERE d.version_id > @after_version::bigint
  AND (sqlc.narg(project_id)::uuid IS NULL OR EXISTS (
       SELECT 1 FROM ledger.pv_usage_summary s WHERE s.project_id = sqlc.narg(project_id) AND s.version_id = d.version_id))
ORDER BY d.version_id
LIMIT @lim;

-- name: FindingsPage :many
-- One row per finding (any source, open or resolved), in ID order; with
-- a project, only those in versions it used.
SELECT f.id, f.advisory_id, f.aliases, f.severity, f.cvss_score, f.package_purl, f.version, f.source, f.state,
       f.first_seen_at, f.resolved_at, coalesce(f.resolved_reason, '')::text AS resolved_reason, f.summary
FROM vuln.pv_findings f
WHERE f.id > @after_id::uuid
  AND (sqlc.narg(project_id)::uuid IS NULL OR EXISTS (
       SELECT 1 FROM ledger.pv_usage_summary s WHERE s.project_id = sqlc.narg(project_id) AND s.version_id = f.version_id))
ORDER BY f.id
LIMIT @lim;
