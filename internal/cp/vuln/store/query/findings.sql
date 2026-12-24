-- name: LockPackages :exec
-- Matching for a package runs one transaction at a time, in package
-- order, so a job matching a changed advisory and one matching a new
-- version of its package cannot each act on a stale view of the other.
SELECT pg_advisory_xact_lock(hashtextextended('vuln.package:' || p, 0))
FROM (SELECT DISTINCT unnest(@purls::text[]) AS p ORDER BY 1) ps;

-- name: AdvisoriesForPackages :many
SELECT DISTINCT a.id, a.doc FROM vuln.advisories a
JOIN vuln.advisory_packages ap ON ap.advisory_id = a.id
WHERE ap.package_purl = ANY(@purls::text[])
ORDER BY a.id;

-- name: AdvisoryDoc :one
SELECT doc FROM vuln.advisories WHERE id = @id;

-- name: OpenFindingsByAdvisory :many
SELECT * FROM vuln.findings WHERE advisory_id = @advisory_id AND source = @source AND state = 'open';

-- name: OpenFindingsByVersions :many
SELECT * FROM vuln.findings WHERE version_id = ANY(@version_ids::bigint[]) AND source = @source AND state = 'open';

-- name: OpenFinding :batchone
-- Opens a finding, or reopens a resolved one. Returns a row only if it
-- was not already open: created is true for a new one.
INSERT INTO vuln.findings (id, advisory_id, version_id, package_purl, version, source, state, first_seen_at, updated_at)
VALUES (@id, @advisory_id, @version_id, @package_purl, @version, @source, 'open', @now, @now)
ON CONFLICT (advisory_id, version_id, source) DO UPDATE
SET state = 'open', resolved_at = NULL, resolved_reason = NULL, updated_at = EXCLUDED.updated_at
WHERE vuln.findings.state = 'resolved'
RETURNING id, first_seen_at, (xmax = 0)::boolean AS created;

-- name: ResolveFinding :batchone
UPDATE vuln.findings SET state = 'resolved', resolved_at = @now, resolved_reason = @reason, updated_at = @now
WHERE id = @id AND state = 'open'
RETURNING id;

-- name: ListFindings :many
-- Findings with their advisory, most severe first, then newest. Filters:
-- scoped (only version_ids), package_purl ('' for any), min_rank (0 for
-- any severity) and states. Keyset paging on (rank, first_seen_at, id).
SELECT f.id, f.advisory_id, f.version_id, f.package_purl, f.version, f.state, f.first_seen_at, f.resolved_at, f.resolved_reason,
       a.summary, a.severity, a.cvss_score, a.aliases, a.withdrawn, a.doc,
       (CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)::int AS rank
FROM vuln.findings f JOIN vuln.advisories a ON a.id = f.advisory_id
WHERE f.source = 'osv'
  AND (NOT sqlc.arg(scoped)::boolean OR f.version_id = ANY(sqlc.arg(version_ids)::bigint[]))
  AND (sqlc.arg(package_purl)::text = '' OR f.package_purl = sqlc.arg(package_purl)::text)
  AND f.state = ANY(sqlc.arg(states)::text[])
  AND (CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) >= sqlc.arg(min_rank)::int
  AND (sqlc.arg(first_page)::boolean OR
       ((CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END), f.first_seen_at, f.id)
         < (sqlc.arg(after_rank)::int, sqlc.arg(after_seen)::timestamptz, sqlc.arg(after_id)::uuid))
ORDER BY rank DESC, f.first_seen_at DESC, f.id DESC
LIMIT sqlc.arg(max_rows)::int;

-- name: AdvisorySummary :one
SELECT id, summary, severity, cvss_score, aliases, withdrawn, modified, published, doc FROM vuln.advisories WHERE id = @id;

-- name: ResolvedFindingsByAdvisory :many
SELECT * FROM vuln.findings WHERE advisory_id = @advisory_id AND source = @source AND state = 'resolved' ORDER BY resolved_at DESC;

-- name: FindingsByIDs :many
SELECT * FROM vuln.findings WHERE id = ANY(@ids::uuid[]) ORDER BY id;
