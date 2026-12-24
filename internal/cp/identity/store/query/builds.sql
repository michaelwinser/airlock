-- name: ObserveBuild :one
-- Returns the build, creating it if missing.
WITH ins AS (
    INSERT INTO identity.builds (id, project_id, external_id, created_at)
    VALUES ($1, $2, $3, $4)
    ON CONFLICT (project_id, external_id) DO NOTHING
    RETURNING id
)
SELECT id FROM ins
UNION ALL
SELECT b.id FROM identity.builds b WHERE b.project_id = $2 AND b.external_id = $3
LIMIT 1;

-- name: BuildsByIDs :many
SELECT b.id, b.external_id, b.created_at, b.project_id, p.path
FROM identity.builds b JOIN identity.projects p ON p.id = b.project_id
WHERE b.id = ANY(sqlc.arg(ids)::uuid[]);

-- name: BuildByName :one
SELECT b.id, b.external_id, b.created_at, b.project_id, p.path
FROM identity.builds b JOIN identity.projects p ON p.id = b.project_id
WHERE p.path = sqlc.arg(path) AND b.external_id = sqlc.arg(external_id);
