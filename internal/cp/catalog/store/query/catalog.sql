-- Upserts are batched (one round trip per batch of events) and keep the
-- earliest first_seen_at, since spooled events can arrive out of order.
-- Callers sort their keys, so concurrent batches lock rows in the same
-- order and cannot deadlock.

-- name: UpsertPackages :batchexec
INSERT INTO catalog.packages (purl, ecosystem, first_seen_at)
VALUES ($1, $2, $3)
ON CONFLICT (purl) DO UPDATE SET first_seen_at = EXCLUDED.first_seen_at
    WHERE EXCLUDED.first_seen_at < catalog.packages.first_seen_at;

-- name: UpsertVersions :batchone
-- DO UPDATE (not DO NOTHING) so that RETURNING yields existing rows too.
INSERT INTO catalog.versions (package_purl, version, first_seen_at)
VALUES ($1, $2, $3)
ON CONFLICT (package_purl, version)
    DO UPDATE SET first_seen_at = least(catalog.versions.first_seen_at, EXCLUDED.first_seen_at)
RETURNING id, (xmax = 0)::boolean AS inserted;

-- name: UpsertArtifacts :batchexec
INSERT INTO catalog.artifacts (version_id, filename, first_seen_at)
VALUES ($1, $2, $3)
ON CONFLICT (version_id, filename) DO UPDATE SET first_seen_at = EXCLUDED.first_seen_at
    WHERE EXCLUDED.first_seen_at < catalog.artifacts.first_seen_at;

-- name: VersionsByID :many
SELECT id, package_purl, version FROM catalog.versions WHERE id = ANY(sqlc.arg(ids)::bigint[]);

-- name: VersionsOf :many
-- A package's versions, or one version when version is not empty.
SELECT id, package_purl, version FROM catalog.versions
WHERE package_purl = sqlc.arg(package_purl)
  AND (sqlc.arg(version)::text = '' OR version = sqlc.arg(version)::text)
ORDER BY id;

-- name: VersionsAfter :many
-- Every version, in ID order, a page at a time.
SELECT id, package_purl, version FROM catalog.versions WHERE id > sqlc.arg(after)::bigint ORDER BY id LIMIT sqlc.arg(max)::int;
