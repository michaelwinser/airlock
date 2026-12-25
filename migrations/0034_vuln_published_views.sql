-- The vuln module's published views (ARCH-MOD-4), for reports and
-- exports. They are a stable contract, documented in the vuln package
-- (internal/cp/vuln): columns are only ever added. Findings are as
-- stored: VEX statements are not applied here.

-- +goose Up
CREATE VIEW vuln.pv_findings AS
SELECT f.id, f.group_id, f.advisory_id, a.aliases, a.severity, a.cvss_score, a.summary,
       f.version_id, f.package_purl, f.version, f.source, f.state, f.first_seen_at, f.resolved_at, f.resolved_reason
FROM vuln.findings f
JOIN vuln.advisories a ON a.id = f.advisory_id;

-- +goose Down
DROP VIEW vuln.pv_findings;
