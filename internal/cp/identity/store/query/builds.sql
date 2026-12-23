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
