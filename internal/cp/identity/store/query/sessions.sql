-- name: InsertSession :exec
INSERT INTO identity.sessions (id, hash, user_name, created_at, expires_at)
VALUES (@id, @hash, @user_name, @created_at, @expires_at);

-- name: LiveSession :one
-- The session a token's hash names, if it has neither ended nor expired.
SELECT id, user_name, created_at, expires_at FROM identity.sessions
WHERE hash = @hash AND ended_at IS NULL AND expires_at > @now;

-- name: EndSession :exec
UPDATE identity.sessions SET ended_at = @at WHERE id = @id AND ended_at IS NULL;
