-- name: LockSettings :one
SELECT require_registered_project, settings_updated_at FROM identity.orgs
WHERE name = 'default'
FOR UPDATE;

-- name: Settings :one
SELECT require_registered_project, settings_updated_at FROM identity.orgs
WHERE name = 'default';

-- name: UpdateSettings :exec
UPDATE identity.orgs SET require_registered_project = $1, settings_updated_at = $2
WHERE name = 'default';
