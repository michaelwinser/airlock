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
