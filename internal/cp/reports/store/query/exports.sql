-- name: InsertExport :exec
INSERT INTO reports.exports (id, dataset, format, project_id, project, since, until, state, by_actor, created_at)
VALUES (@id, @dataset, @format, sqlc.narg(project_id), @project, sqlc.narg(since), sqlc.narg(until), 'queued', @by_actor, @created_at);

-- name: GetExport :one
SELECT id, dataset, format, project_id, project, since, until, state, error, files, by_actor, created_at, finished_at
FROM reports.exports WHERE id = @id;

-- name: ListExports :many
SELECT id, dataset, format, project_id, project, since, until, state, error, files, by_actor, created_at, finished_at
FROM reports.exports ORDER BY created_at DESC, id DESC LIMIT @lim;

-- name: StartExport :exec
UPDATE reports.exports SET state = 'running' WHERE id = @id AND state IN ('queued', 'running');

-- name: FinishExport :exec
UPDATE reports.exports SET state = 'done', files = @files, error = '', finished_at = @finished_at WHERE id = @id;

-- name: FailExport :exec
UPDATE reports.exports SET state = 'failed', error = @error, finished_at = @finished_at WHERE id = @id;

-- name: ProjectByPath :one
SELECT id, path FROM identity.pv_projects WHERE path = @path;

-- name: ProjectByID :one
SELECT id, path FROM identity.pv_projects WHERE id = @id;
