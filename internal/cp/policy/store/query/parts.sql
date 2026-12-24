-- name: InsertPart :exec
INSERT INTO policy.snapshot_parts (digest, kind, size, gz, created_at) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (digest) DO UPDATE SET created_at = EXCLUDED.created_at;

-- name: LatestPart :one
SELECT digest, size FROM policy.snapshot_parts WHERE kind = $1 ORDER BY created_at DESC, digest LIMIT 1;

-- name: Part :one
SELECT gz FROM policy.snapshot_parts WHERE digest = $1;

-- name: PruneParts :exec
-- Keeps the newest @keep parts of a kind: edges still fetching one a
-- revision or two old find it.
DELETE FROM policy.snapshot_parts p WHERE p.kind = @kind AND p.digest NOT IN (
    SELECT digest FROM policy.snapshot_parts WHERE kind = @kind ORDER BY created_at DESC, digest LIMIT @keep
);
