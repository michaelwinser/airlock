-- VEX statements (DESIGN §7.6, M7): what someone, or a report, says of a
-- vulnerability in a package's versions: not_affected, affected, fixed or
-- under_investigation. Reports show them; policy rules can test them
-- (advisories' vex), but nothing is relaxed unless a rule says so.
--
-- A statement names the vulnerability by any of its IDs, and applies to
-- every finding of that vulnerability, whatever ID a source reported it
-- under. versions is empty for every version, a version, or a vers range
-- (vers:npm/>=1.0.0|<2.0.0). The newest statement that applies wins.
-- Statements are revoked, not deleted. A report's statements (source is
-- the report's) replace that source's earlier statement of the same
-- vulnerability and versions; people's (source 'manual') stand until
-- revoked.

-- +goose Up
CREATE TABLE vuln.vex_statements (
    id            uuid        PRIMARY KEY,
    advisory      text        NOT NULL,
    package_purl  text        NOT NULL,
    versions      text        NOT NULL DEFAULT '',
    status        text        NOT NULL CHECK (status IN ('not_affected', 'affected', 'fixed', 'under_investigation')),
    justification text        NOT NULL DEFAULT '',
    detail        text        NOT NULL DEFAULT '',
    author        text        NOT NULL,
    source        text        NOT NULL,
    created_at    timestamptz NOT NULL,
    revoked_at    timestamptz,
    revoked_by    text
);
CREATE INDEX vex_package ON vuln.vex_statements (package_purl) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX vex_reported ON vuln.vex_statements (source, advisory, package_purl, versions)
    WHERE revoked_at IS NULL AND source <> 'manual';

-- +goose Down
DROP TABLE vuln.vex_statements;
