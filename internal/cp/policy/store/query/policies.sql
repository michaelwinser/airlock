-- name: LockPolicy :exec
-- Serializes changes to one policy, so concurrent applies get distinct
-- revisions.
SELECT pg_advisory_xact_lock(hashtextextended('policy.policies:' || @name::text, 0));

-- name: LatestPolicy :one
SELECT * FROM policy.policies WHERE name = $1 ORDER BY revision DESC LIMIT 1;

-- name: PoliciesInForce :many
SELECT * FROM (
    SELECT DISTINCT ON (name) * FROM policy.policies ORDER BY name, revision DESC
) latest WHERE source IS NOT NULL ORDER BY name;

-- name: InsertPolicy :exec
INSERT INTO policy.policies (name, revision, source, fail_mode, rules, applied_by, applied_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);
