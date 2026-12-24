-- name: LatestSnapshot :one
SELECT * FROM policy.snapshots ORDER BY revision DESC LIMIT 1;

-- name: LockSnapshots :exec
-- Serializes issuing, so replicas never issue the same revision twice.
SELECT pg_advisory_xact_lock(hashtextextended('policy.snapshots', 0));

-- name: InsertSnapshot :exec
INSERT INTO policy.snapshots (revision, issued_at, digest, envelope, envelope_v1, decision_seq) VALUES ($1, $2, $3, $4, $5, $6);
