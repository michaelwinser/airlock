-- Upserts are batched (one round trip per batch of events) and keep the
-- earliest first_seen_at, since spooled events can arrive out of order.
-- Callers sort their keys, so concurrent batches lock rows in the same
-- order and cannot deadlock.

-- name: UpsertPackages :batchexec
-- last_seen_at moves forward at most once an hour, so that busy packages
-- are not rewritten on every batch.
INSERT INTO catalog.packages (purl, ecosystem, first_seen_at, last_seen_at)
VALUES ($1, $2, $3, $3)
ON CONFLICT (purl) DO UPDATE SET
    first_seen_at = least(catalog.packages.first_seen_at, EXCLUDED.first_seen_at),
    last_seen_at = greatest(catalog.packages.last_seen_at, EXCLUDED.last_seen_at)
    WHERE EXCLUDED.first_seen_at < catalog.packages.first_seen_at
       OR EXCLUDED.last_seen_at > catalog.packages.last_seen_at + interval '1 hour';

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
SELECT id, package_purl, version, published_at FROM catalog.versions WHERE id = ANY(sqlc.arg(ids)::bigint[]);

-- name: VersionsOf :many
-- A package's versions, or one version when version is not empty.
SELECT id, package_purl, version, published_at FROM catalog.versions
WHERE package_purl = sqlc.arg(package_purl)
  AND (sqlc.arg(version)::text = '' OR version = sqlc.arg(version)::text)
ORDER BY id;

-- name: VersionsAfter :many
-- Every version, in ID order, a page at a time.
SELECT id, package_purl, version, published_at FROM catalog.versions WHERE id > sqlc.arg(after)::bigint ORDER BY id LIMIT sqlc.arg(max)::int;

-- name: PackagesToPoll :many
-- Packages served since used_since whose releases were last read before
-- polled_before (or never), least recently read first.
SELECT purl FROM catalog.packages
WHERE last_seen_at >= sqlc.arg(used_since)
  AND (releases_polled_at IS NULL OR releases_polled_at < sqlc.arg(polled_before))
ORDER BY releases_polled_at NULLS FIRST, purl
LIMIT sqlc.arg(max)::int;

-- name: MarkPolled :exec
UPDATE catalog.packages SET releases_polled_at = sqlc.arg(at) WHERE purl = sqlc.arg(purl);

-- name: SetPublished :many
-- Records publish times the catalog did not have, or that changed, and
-- returns the versions changed.
UPDATE catalog.versions v SET published_at = r.published_at
FROM (SELECT unnest(sqlc.arg(versions)::text[]) AS version, unnest(sqlc.arg(published)::timestamptz[]) AS published_at) AS r
WHERE v.package_purl = sqlc.arg(package_purl) AND v.version = r.version
  AND v.published_at IS DISTINCT FROM r.published_at
RETURNING v.id;

-- name: InsertReleases :many
-- Puts versions read from upstream in the catalog; those it has already
-- are left alone. Returns the IDs inserted.
INSERT INTO catalog.versions (package_purl, version, first_seen_at, published_at, source)
SELECT sqlc.arg(package_purl), r.version, sqlc.arg(at), r.published_at, 'upstream'
FROM (SELECT unnest(sqlc.arg(versions)::text[]) AS version, unnest(sqlc.arg(published)::timestamptz[]) AS published_at) AS r
ORDER BY r.version
ON CONFLICT (package_purl, version) DO NOTHING
RETURNING id;
