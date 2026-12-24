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

-- name: SetBuildMetadata :exec
-- Sets a field unless a newer event already did.
INSERT INTO identity.build_metadata (build_id, field, value, at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (build_id, field) DO UPDATE SET value = excluded.value, at = excluded.at
WHERE identity.build_metadata.at <= excluded.at;

-- name: BuildMetadata :many
SELECT build_id, field, value FROM identity.build_metadata
WHERE build_id = ANY(sqlc.arg(ids)::uuid[]);

-- name: LatestBuild :one
SELECT b.id, b.external_id, b.created_at, b.project_id, p.path
FROM identity.build_metadata m
JOIN identity.builds b ON b.id = m.build_id
JOIN identity.projects p ON p.id = b.project_id
WHERE m.field = 'branch' AND m.value = sqlc.arg(branch) AND b.project_id = sqlc.arg(project_id)
ORDER BY b.created_at DESC, b.id DESC
LIMIT 1;
