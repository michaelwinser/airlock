-- Vulnerability advisories from OSV (DESIGN §6.8, §9): the advisory store
-- the vuln module matches against. Advisories are facts; a modified or
-- withdrawn advisory replaces the current row and its previous version is
-- kept in advisory_history.

-- +goose Up
CREATE SCHEMA vuln;

CREATE TABLE vuln.advisories (
    id           text        PRIMARY KEY,            -- OSV ID, such as GHSA-…, GO-…, MAL-…
    modified     timestamptz NOT NULL,
    published    timestamptz,
    withdrawn    timestamptz,                        -- set when the source withdrew it
    summary      text        NOT NULL DEFAULT '',
    severity     text        NOT NULL,               -- critical, high, medium, low or unknown
    cvss_score   real,                               -- highest CVSS base score; NULL if none
    aliases      text[]      NOT NULL DEFAULT '{}',
    doc          jsonb       NOT NULL,               -- the OSV record as fetched
    ingested_at  timestamptz NOT NULL,               -- first ingested
    updated_at   timestamptz NOT NULL
);

-- Which packages each advisory names, as versionless package URLs in the
-- catalog's spelling, so matching looks advisories up by package.
CREATE TABLE vuln.advisory_packages (
    package_purl text NOT NULL,
    advisory_id  text NOT NULL REFERENCES vuln.advisories (id),
    PRIMARY KEY (package_purl, advisory_id)
);
CREATE INDEX advisory_packages_advisory ON vuln.advisory_packages (advisory_id);

CREATE TABLE vuln.advisory_history (
    advisory_id text        NOT NULL,
    modified    timestamptz NOT NULL,
    doc         jsonb       NOT NULL,
    replaced_at timestamptz NOT NULL,
    PRIMARY KEY (advisory_id, modified)
);

-- One row per OSV ecosystem feed: how far it has been read.
CREATE TABLE vuln.feeds (
    ecosystem       text        PRIMARY KEY,         -- OSV's name, such as crates.io
    watermark       timestamptz,                     -- newest modified time ingested; NULL before bootstrap
    bootstrapped_at timestamptz,
    synced_at       timestamptz,                     -- last successful sync
    attempted_at    timestamptz,
    last_error      text                             -- of the last attempt; NULL if it succeeded
);

-- +goose Down
DROP SCHEMA vuln CASCADE;
