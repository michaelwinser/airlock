-- name: InsertEdge :one
INSERT INTO identity.principals (id, kind, name, created_at)
VALUES ($1, 'edge', $2, $3)
ON CONFLICT (kind, name) DO NOTHING
RETURNING id, name, created_at;

-- name: EdgeByName :one
SELECT id, name, created_at FROM identity.principals
WHERE kind = 'edge' AND name = $1 AND disabled_at IS NULL;

-- name: ListEdges :many
SELECT p.id, p.name, p.created_at, max(t.last_used_at)::timestamptz AS last_used_at
FROM identity.principals p
LEFT JOIN identity.tokens t ON t.principal_id = p.id AND t.revoked_at IS NULL
WHERE p.kind = 'edge' AND p.disabled_at IS NULL AND p.name > sqlc.arg(after)::text
GROUP BY p.id
ORDER BY p.name
LIMIT sqlc.arg(max_rows);

-- name: InsertToken :exec
INSERT INTO identity.tokens (id, principal_id, hash, created_at)
VALUES ($1, $2, $3, $4);

-- name: TokenPrincipal :one
SELECT t.id AS token_id, t.last_used_at, p.id, p.kind, p.name, p.created_at
FROM identity.tokens t
JOIN identity.principals p ON p.id = t.principal_id
WHERE t.hash = $1 AND t.revoked_at IS NULL AND p.disabled_at IS NULL;

-- name: TouchToken :exec
UPDATE identity.tokens SET last_used_at = $2 WHERE id = $1;
