-- External findings (DESIGN §7.6, M7): findings reported by scanners and
-- Dependency-Track (POST /v1/findings:ingest), kept with their source
-- beside the findings Airlock matches from OSV (source 'osv').
--
-- An advisory a report names that OSV does not have is stored with the
-- report's source and a minimal OSV-shaped record. It names no packages
-- (vuln.advisory_packages), so OSV matching never uses it, and OSV's own
-- record replaces it if OSV later publishes the same ID.

-- +goose Up
ALTER TABLE vuln.advisories ADD COLUMN source text NOT NULL DEFAULT 'osv';
CREATE INDEX findings_source ON vuln.findings (source, version_id) WHERE source <> 'osv';

-- +goose Down
DROP INDEX vuln.findings_source;
ALTER TABLE vuln.advisories DROP COLUMN source;
