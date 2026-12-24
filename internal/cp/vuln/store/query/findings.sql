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
-- A new finding starts as a group of its own.
INSERT INTO vuln.findings (id, group_id, advisory_id, version_id, package_purl, version, source, state, first_seen_at, updated_at)
VALUES (@id, @id, @advisory_id, @version_id, @package_purl, @version, @source, 'open', @now, @now)
ON CONFLICT (advisory_id, version_id, source) DO UPDATE
SET state = 'open', resolved_at = NULL, resolved_reason = NULL, updated_at = EXCLUDED.updated_at
WHERE vuln.findings.state = 'resolved'
RETURNING id, first_seen_at, (xmax = 0)::boolean AS created;

-- name: ResolveFinding :batchone
UPDATE vuln.findings SET state = 'resolved', resolved_at = @now, resolved_reason = @reason, updated_at = @now
WHERE id = @id AND state = 'open'
RETURNING id;

-- name: ListFindingGroups :many
-- Finding groups (migration 0012), most severe first, then newest. A
-- group is open if any member is; its rank is its open members' highest
-- severity (all members', if none is open). Members can be of any
-- source (migration 0022). Filters: scoped (only version_ids),
-- package_purl ('' for any), source (a member of it; '' for any),
-- min_rank (0 for any severity) and states. Keyset paging on (rank, first_seen_at, group_id).
WITH g AS (
    SELECT COALESCE(f.group_id, f.id)::uuid AS group_id,
           COALESCE(max((CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)) FILTER (WHERE f.state = 'open'), max((CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)))::int AS rank,
           min(f.first_seen_at)::timestamptz AS first_seen_at,
           bool_or(f.state = 'open')::boolean AS open,
           bool_or(f.source = sqlc.arg(source)::text)::boolean AS has_source
    FROM vuln.findings f JOIN vuln.advisories a ON a.id = f.advisory_id
    WHERE (NOT sqlc.arg(scoped)::boolean OR f.version_id = ANY(sqlc.arg(version_ids)::bigint[]))
      AND (sqlc.arg(package_purl)::text = '' OR f.package_purl = sqlc.arg(package_purl)::text)
    GROUP BY COALESCE(f.group_id, f.id)
)
SELECT g.group_id, g.rank, g.first_seen_at FROM g
WHERE (CASE WHEN g.open THEN 'open' ELSE 'resolved' END) = ANY(sqlc.arg(states)::text[])
  AND g.rank >= sqlc.arg(min_rank)::int
  AND (sqlc.arg(source)::text = '' OR g.has_source)
  AND (sqlc.arg(first_page)::boolean OR
       (g.rank, g.first_seen_at, g.group_id) < (sqlc.arg(after_rank)::int, sqlc.arg(after_seen)::timestamptz, sqlc.arg(after_id)::uuid))
ORDER BY g.rank DESC, g.first_seen_at DESC, g.group_id DESC
LIMIT sqlc.arg(max_rows)::int;

-- name: GroupMembers :many
-- The findings of some groups, with their advisories, oldest first.
SELECT f.id, f.group_id, f.advisory_id, f.version_id, f.package_purl, f.version, f.state,
       f.first_seen_at, f.resolved_at, f.resolved_reason, a.doc, f.source
FROM vuln.findings f JOIN vuln.advisories a ON a.id = f.advisory_id
WHERE (f.group_id = ANY(@group_ids::uuid[]) OR (f.group_id IS NULL AND f.id = ANY(@group_ids::uuid[])))
ORDER BY f.first_seen_at, f.id;

-- name: AdvisoriesNamed :many
-- Advisories with this ID or alias.
SELECT id, doc FROM vuln.advisories WHERE id = @name OR aliases @> ARRAY[@name::text] ORDER BY id;

-- name: GroupsOfAdvisories :many
SELECT DISTINCT COALESCE(group_id, id)::uuid AS group_id FROM vuln.findings
WHERE advisory_id = ANY(@advisory_ids::text[]);

-- name: VersionFindings :many
-- Every finding of some versions, any state and source, with its
-- advisory's IDs, oldest first per version: what grouping reads.
SELECT f.id, f.group_id, f.version_id, f.package_purl, f.version, f.state, f.advisory_id, a.aliases
FROM vuln.findings f JOIN vuln.advisories a ON a.id = f.advisory_id
WHERE f.version_id = ANY(@version_ids::bigint[])
ORDER BY f.version_id, f.first_seen_at, f.id;

-- name: SetFindingGroup :batchexec
UPDATE vuln.findings SET group_id = @group_id WHERE id = @id;

-- name: Ungrouped :one
SELECT EXISTS (SELECT 1 FROM vuln.findings WHERE group_id IS NULL)::boolean;

-- name: OpenAdvisoriesOf :many
-- The advisories of the versions' open findings: the facts policy rules
-- test (internal/shared/rules). Once per advisory, however many sources
-- report it.
-- With each, its finding group and the version's package and version,
-- for the VEX statements that apply (migration 0023).
SELECT DISTINCT f.version_id, a.id, a.aliases, a.severity, a.cvss_score, (a.withdrawn IS NOT NULL)::bool AS withdrawn,
       COALESCE(f.group_id, f.id)::uuid AS group_id, f.package_purl, f.version
FROM vuln.findings f JOIN vuln.advisories a ON a.id = f.advisory_id
WHERE f.version_id = ANY(@version_ids::bigint[]) AND f.state = 'open'
ORDER BY f.version_id, a.id;
