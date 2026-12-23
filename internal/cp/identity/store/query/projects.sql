-- name: InsertProject :one
INSERT INTO identity.projects (id, org_id, path, created_at)
VALUES ($1, (SELECT id FROM identity.orgs WHERE name = 'default'), $2, $3)
ON CONFLICT (path) DO NOTHING
RETURNING id, path, created_at;

-- name: ProjectByPath :one
SELECT id, path, created_at FROM identity.projects WHERE path = $1;

-- name: ProjectByID :one
SELECT id, path, created_at FROM identity.projects WHERE id = $1;

-- name: ListProjects :many
SELECT id, path, created_at FROM identity.projects
WHERE path > sqlc.arg(after)::text
ORDER BY path
LIMIT sqlc.arg(max_rows);
