-- name: LatestSnapshot :one
SELECT * FROM policy.snapshots ORDER BY revision DESC LIMIT 1;

-- name: LockSnapshots :exec
-- Serializes issuing, so replicas never issue the same revision twice.
SELECT pg_advisory_xact_lock(hashtextextended('policy.snapshots', 0));

-- name: InsertSnapshot :exec
INSERT INTO policy.snapshots (revision, issued_at, digest, envelope) VALUES ($1, $2, $3, $4);
