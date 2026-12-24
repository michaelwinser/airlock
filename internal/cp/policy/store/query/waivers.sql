-- name: InsertWaiver :one
INSERT INTO policy.waivers (id, purl, rules, reason, created_by, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: WaiverByID :one
SELECT * FROM policy.waivers WHERE id = $1;

-- name: RevokeWaiver :one
UPDATE policy.waivers SET revoked_by = @revoked_by, revoked_at = @revoked_at
WHERE id = @id AND revoked_at IS NULL AND expired_at IS NULL
RETURNING *;

-- name: ListWaivers :many
-- Every waiver, newest first, or only those in force.
SELECT * FROM policy.waivers
WHERE NOT @active_only::boolean OR (revoked_at IS NULL AND expired_at IS NULL AND expires_at > @now)
ORDER BY id DESC
LIMIT 1000;

-- name: ActiveWaivers :many
-- Waivers in force at now, for decisions and the snapshot.
SELECT id, purl, rules FROM policy.waivers
WHERE revoked_at IS NULL AND expired_at IS NULL AND expires_at > @now
ORDER BY purl, id;

-- name: ActiveWaiversFor :many
-- Waivers in force at now that cover any of the package URLs (versioned
-- or not).
SELECT purl, rules FROM policy.waivers
WHERE revoked_at IS NULL AND expired_at IS NULL AND expires_at > @now AND purl = ANY(@purls::text[]);

-- name: MarkExpiring :many
-- Waivers in force that expire before soon and have not been warned
-- about; marks them warned.
UPDATE policy.waivers SET expiring_sent_at = @now
WHERE revoked_at IS NULL AND expired_at IS NULL AND expiring_sent_at IS NULL AND expires_at <= @soon AND expires_at > @now
RETURNING *;

-- name: MarkExpired :many
-- Waivers whose expiry has come and not been processed; marks them.
UPDATE policy.waivers SET expired_at = @now
WHERE revoked_at IS NULL AND expired_at IS NULL AND expires_at <= @now
RETURNING *;

-- name: DecidedVersionsOf :many
-- The catalog versions with decisions that a package URL covers: the
-- version, or every version of a versionless one.
SELECT version_id FROM policy.decisions WHERE purl = @purl OR starts_with(purl, @purl || '@');
