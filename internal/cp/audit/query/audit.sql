-- name: InsertEntry :exec
INSERT INTO audit.log (id, at, actor, action, target, before, after)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: Entries :many
SELECT id, at, actor, action, target, before, after FROM audit.log
WHERE target = $1 ORDER BY id;
