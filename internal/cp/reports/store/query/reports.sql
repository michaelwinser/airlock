-- The report catalog (M9a). Each reads published views only.

-- name: ReportUsageByEcosystem :many
-- Per project and ecosystem: the packages and versions it used, seen on
-- or after @since.
SELECT p.path AS project, v.ecosystem, count(DISTINCT v.purl)::bigint AS packages, count(*)::bigint AS versions,
       max(s.last_seen)::timestamptz AS last_seen
FROM ledger.pv_usage_summary s
JOIN identity.pv_projects p ON p.id = s.project_id
JOIN catalog.pv_versions v ON v.id = s.version_id
WHERE s.last_seen >= @since AND (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id))
GROUP BY p.path, v.ecosystem
ORDER BY p.path, v.ecosystem;

-- name: ReportVersionDrift :many
-- Packages used in more than one version, or not in their newest known
-- release (by publish time), seen on or after @since.
WITH used AS (
    SELECT v.purl, v.ecosystem, v.version, s.project_id
    FROM ledger.pv_usage_summary s
    JOIN catalog.pv_versions v ON v.id = s.version_id
    WHERE s.last_seen >= @since AND (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id))
), latest AS (
    SELECT DISTINCT ON (purl) purl, version
    FROM catalog.pv_versions
    WHERE published_at IS NOT NULL
    ORDER BY purl, published_at DESC, version DESC
)
SELECT u.purl, u.ecosystem, count(DISTINCT u.version)::bigint AS versions_in_use,
       array_agg(DISTINCT u.version ORDER BY u.version)::text[] AS versions,
       coalesce(l.version, '')::text AS latest_known,
       count(DISTINCT u.project_id)::bigint AS projects,
       (count(DISTINCT u.project_id) - count(DISTINCT u.project_id) FILTER (WHERE u.version = l.version))::bigint AS projects_behind
FROM used u
LEFT JOIN latest l ON l.purl = u.purl
GROUP BY u.purl, u.ecosystem, l.version
HAVING count(DISTINCT u.version) > 1 OR (l.version IS NOT NULL AND bool_and(u.version <> l.version))
ORDER BY projects_behind DESC, versions_in_use DESC, u.purl;

-- name: ReportPendingAge :many
-- Versions waiting for a decision, oldest first.
SELECT d.id, v.purl, v.ecosystem, v.version, d.state_since, d.rules
FROM policy.pv_decisions d
JOIN catalog.pv_versions v ON v.id = d.version_id
WHERE d.state = 'pending'
ORDER BY d.state_since, v.purl, v.version;

-- name: ReportExposure :many
-- Per day from @since to @until (UTC): open findings (groups) in
-- versions that projects had fetched by the end of that day.
WITH days AS (
    SELECT generate_series(@since::date, @until::date, interval '1 day')::date AS day
), exposed AS (
    SELECT s.project_id, s.version_id, s.first_seen, coalesce(f.group_id, f.id) AS grp, f.severity, f.first_seen_at, f.resolved_at
    FROM ledger.pv_usage_summary s
    JOIN vuln.pv_findings f ON f.version_id = s.version_id
    WHERE sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id)
)
SELECT d.day::date AS day,
       count(DISTINCT x.grp)::bigint AS open_findings,
       count(DISTINCT x.grp) FILTER (WHERE x.severity = 'critical')::bigint AS critical,
       count(DISTINCT x.grp) FILTER (WHERE x.severity = 'high')::bigint AS high,
       count(DISTINCT x.project_id)::bigint AS projects,
       count(DISTINCT x.version_id)::bigint AS versions
FROM days d
LEFT JOIN exposed x ON x.first_seen < d.day + 1 AND x.first_seen_at < d.day + 1 AND (x.resolved_at IS NULL OR x.resolved_at >= d.day + 1)
GROUP BY d.day
ORDER BY d.day;

-- name: ReportBlockedFetches :many
-- Fetches the edges refused (401 or 403) on or after @since, grouped by
-- project and version, with the version's decision now.
SELECT coalesce(p.path, '')::text AS project, e.ecosystem, e.purl, e.version, e.status,
       count(*)::bigint AS fetches, max(e.at)::timestamptz AS last_at,
       coalesce(d.state, '')::text AS decision_now, coalesce(d.rules, '{}')::text[] AS rules_now
FROM ledger.pv_usage_events e
LEFT JOIN identity.pv_projects p ON p.id = e.project_id
LEFT JOIN catalog.pv_versions v ON v.purl = e.purl AND v.version = e.version
LEFT JOIN policy.pv_decisions d ON d.version_id = v.id
WHERE e.at >= @since AND e.status IN (401, 403)
  AND (sqlc.narg(project_id)::uuid IS NULL OR e.project_id = sqlc.narg(project_id))
GROUP BY p.path, e.ecosystem, e.purl, e.version, e.status, d.state, d.rules
ORDER BY fetches DESC, last_at DESC;

-- name: ReportLicenseInventory :many
-- Per declared license, the packages and versions in use (fetched on or
-- after @since) and the projects using them; '' is unknown.
SELECT v.license, array_agg(DISTINCT v.ecosystem ORDER BY v.ecosystem)::text[] AS ecosystems,
       count(DISTINCT v.purl)::bigint AS packages, count(DISTINCT v.id)::bigint AS versions,
       count(DISTINCT s.project_id)::bigint AS projects
FROM ledger.pv_usage_summary s
JOIN catalog.pv_versions v ON v.id = s.version_id
WHERE s.last_seen >= @since AND (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id))
GROUP BY v.license
ORDER BY v.license = '', versions DESC, v.license;
