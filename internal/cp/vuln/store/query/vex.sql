-- name: InsertVEX :one
INSERT INTO vuln.vex_statements (id, advisory, package_purl, versions, status, justification, detail, author, source, created_at)
VALUES (@id, @advisory, @package_purl, @versions, @status, @justification, @detail, @author, @source, @now)
RETURNING *;

-- name: RevokeReportedVEX :many
-- Ends a source's statement of the same vulnerability and versions,
-- before a report states it again.
UPDATE vuln.vex_statements SET revoked_at = @now, revoked_by = @source::text
WHERE source = @source::text AND advisory = @advisory AND package_purl = @package_purl AND versions = @versions AND revoked_at IS NULL
RETURNING *;

-- name: RevokeVEX :one
UPDATE vuln.vex_statements SET revoked_at = @now, revoked_by = @by::text
WHERE id = @id AND revoked_at IS NULL
RETURNING *;

-- name: VEXStatement :one
SELECT * FROM vuln.vex_statements WHERE id = @id;

-- name: ListVEX :many
-- Newest first.
SELECT * FROM vuln.vex_statements
WHERE (sqlc.arg(all_states)::boolean OR revoked_at IS NULL)
  AND (sqlc.arg(package_purl)::text = '' OR package_purl = sqlc.arg(package_purl)::text)
ORDER BY created_at DESC, id DESC
LIMIT 1000;

-- name: ActiveVEXFor :many
-- The statements in force for some packages, newest first.
SELECT * FROM vuln.vex_statements
WHERE package_purl = ANY(@package_purls::text[]) AND revoked_at IS NULL
ORDER BY created_at DESC, id DESC;

-- name: ActiveReportedVEX :one
SELECT * FROM vuln.vex_statements
WHERE source = @source AND advisory = @advisory AND package_purl = @package_purl AND versions = @versions AND revoked_at IS NULL;

-- name: RevokeUnstatedVEX :execrows
-- Ends a source's statements of the versions its report names
-- (package@version) that the report no longer makes.
UPDATE vuln.vex_statements SET revoked_at = @now, revoked_by = @source::text
WHERE source = @source::text AND revoked_at IS NULL
  AND (package_purl || '@' || versions) = ANY(@named::text[])
  AND NOT (id = ANY(@keep::uuid[]));
