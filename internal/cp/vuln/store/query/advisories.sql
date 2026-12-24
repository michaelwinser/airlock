-- name: ArchiveAdvisory :batchexec
-- Keeps the current version of an advisory that is about to be replaced
-- by a newer one.
INSERT INTO vuln.advisory_history (advisory_id, modified, doc, replaced_at)
SELECT a.id, a.modified, a.doc, @now FROM vuln.advisories a
WHERE a.id = @advisory_id AND a.modified < @newer
ON CONFLICT DO NOTHING;

-- name: UpsertAdvisory :batchone
-- Inserts an OSV advisory, or replaces it with a newer version, or
-- replaces one a report supplied (migration 0022). Returns its ID only if
-- it changed; an older or same version returns no row.
INSERT INTO vuln.advisories (id, modified, published, withdrawn, summary, severity, cvss_score, aliases, doc, ingested_at, updated_at)
VALUES (@id, @modified, @published, @withdrawn, @summary, @severity, @cvss_score, @aliases, @doc, @now, @now)
ON CONFLICT (id) DO UPDATE SET
    modified = EXCLUDED.modified, published = EXCLUDED.published, withdrawn = EXCLUDED.withdrawn,
    summary = EXCLUDED.summary, severity = EXCLUDED.severity, cvss_score = EXCLUDED.cvss_score,
    aliases = EXCLUDED.aliases, doc = EXCLUDED.doc, updated_at = EXCLUDED.updated_at, source = 'osv'
WHERE EXCLUDED.modified > vuln.advisories.modified OR vuln.advisories.source <> 'osv'
RETURNING id;

-- name: UpsertReportedAdvisory :batchexec
-- Stores an advisory a report names, unless OSV has it (or another
-- source supplied it first): a report never replaces OSV's record. The
-- same source can update its own.
INSERT INTO vuln.advisories (id, modified, published, summary, severity, cvss_score, aliases, doc, ingested_at, updated_at, source)
VALUES (@id, @modified, @published, @summary, @severity, @cvss_score, @aliases, @doc, @now, @now, @source)
ON CONFLICT (id) DO UPDATE SET
    modified = EXCLUDED.modified, summary = EXCLUDED.summary, severity = EXCLUDED.severity,
    cvss_score = EXCLUDED.cvss_score, aliases = EXCLUDED.aliases, doc = EXCLUDED.doc, updated_at = EXCLUDED.updated_at
WHERE vuln.advisories.source = EXCLUDED.source;

-- name: ClearAdvisoryPackages :batchexec
DELETE FROM vuln.advisory_packages WHERE advisory_id = @advisory_id;

-- name: SetAdvisoryPackages :batchexec
INSERT INTO vuln.advisory_packages (package_purl, advisory_id)
SELECT DISTINCT unnest(@package_purls::text[]), @advisory_id::text
ON CONFLICT DO NOTHING;

-- name: Feed :one
SELECT * FROM vuln.feeds WHERE ecosystem = @ecosystem;

-- name: Feeds :many
SELECT * FROM vuln.feeds ORDER BY ecosystem;

-- name: FeedSucceeded :exec
INSERT INTO vuln.feeds (ecosystem, watermark, bootstrapped_at, synced_at, attempted_at, last_error)
VALUES (@ecosystem, @watermark, @now, @now, @now, NULL)
ON CONFLICT (ecosystem) DO UPDATE SET
    watermark = GREATEST(vuln.feeds.watermark, EXCLUDED.watermark),
    bootstrapped_at = COALESCE(vuln.feeds.bootstrapped_at, EXCLUDED.bootstrapped_at),
    synced_at = EXCLUDED.synced_at, attempted_at = EXCLUDED.attempted_at, last_error = NULL;

-- name: FeedFailed :exec
INSERT INTO vuln.feeds (ecosystem, attempted_at, last_error) VALUES (@ecosystem, @now, @last_error)
ON CONFLICT (ecosystem) DO UPDATE SET attempted_at = EXCLUDED.attempted_at, last_error = EXCLUDED.last_error;

-- name: AdvisoryCount :one
SELECT count(*)::bigint FROM vuln.advisories;

-- name: LiveAdvisoriesAfter :many
-- Advisories not withdrawn, a page at a time in ID order: the snapshot's
-- advisory index.
SELECT id, aliases, severity, cvss_score, doc FROM vuln.advisories
WHERE withdrawn IS NULL AND id > @after::text ORDER BY id LIMIT @lim;
