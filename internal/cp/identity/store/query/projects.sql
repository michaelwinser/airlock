-- name: RegisterProject :one
-- Registers path, or registers an observed project in place. Returns no
-- row when path is already registered.
INSERT INTO identity.projects (id, org_id, path, created_at, registered_at)
VALUES ($1, (SELECT id FROM identity.orgs WHERE name = 'default'), $2, $3, $3)
ON CONFLICT (path) DO UPDATE SET registered_at = EXCLUDED.registered_at
    WHERE identity.projects.registered_at IS NULL
RETURNING id, path, created_at, registered_at;

-- name: ObserveProject :one
-- Returns the project at path, creating it unregistered if missing.
WITH ins AS (
    INSERT INTO identity.projects (id, org_id, path, created_at)
    VALUES ($1, (SELECT id FROM identity.orgs WHERE name = 'default'), $2, $3)
    ON CONFLICT (path) DO NOTHING
    RETURNING id
)
SELECT id FROM ins
UNION ALL
SELECT p.id FROM identity.projects p WHERE p.path = $2
LIMIT 1;

-- name: ProjectByPath :one
SELECT id, path, created_at, registered_at FROM identity.projects WHERE path = $1;

-- name: ProjectByID :one
SELECT id, path, created_at, registered_at FROM identity.projects WHERE id = $1;

-- name: ListProjects :many
SELECT id, path, created_at, registered_at FROM identity.projects
WHERE path > sqlc.arg(after)::text
ORDER BY path
LIMIT sqlc.arg(max_rows);

-- name: ProjectsByIDs :many
SELECT id, path, created_at, registered_at FROM identity.projects WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: RegisteredPaths :many
SELECT path FROM identity.projects WHERE registered_at IS NOT NULL;
