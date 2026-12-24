-- Findings (DESIGN §6.8 step 2, §9): which catalog versions an advisory
-- affects. Derived: matching recomputes them from advisories and the
-- catalog. A finding is resolved, not deleted, when the advisory stops
-- affecting the version (it was withdrawn or its ranges changed); it
-- reopens if it affects it again.

-- +goose Up
CREATE TABLE vuln.findings (
    id              uuid        PRIMARY KEY,
    advisory_id     text        NOT NULL REFERENCES vuln.advisories (id),
    version_id      bigint      NOT NULL,           -- catalog.versions.id (another module's: no foreign key, ARCH-MOD-3)
    package_purl    text        NOT NULL,
    version         text        NOT NULL,
    source          text        NOT NULL DEFAULT 'osv',
    state           text        NOT NULL CHECK (state IN ('open', 'resolved')),
    first_seen_at   timestamptz NOT NULL,
    resolved_at     timestamptz,
    resolved_reason text,                           -- withdrawn or not_affected
    updated_at      timestamptz NOT NULL,
    UNIQUE (advisory_id, version_id, source)
);
CREATE INDEX findings_version ON vuln.findings (version_id);
CREATE INDEX findings_open ON vuln.findings (state, first_seen_at) WHERE state = 'open';

-- +goose Down
DROP TABLE vuln.findings;
