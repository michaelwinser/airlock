-- The package catalog (DESIGN §4.3, §9): every package, version and
-- artifact the edges have served, upserted from usage events.

-- +goose Up
CREATE SCHEMA catalog;

CREATE TABLE catalog.packages (
    purl          text        PRIMARY KEY, -- versionless, such as pkg:npm/lodash
    ecosystem     text        NOT NULL,
    first_seen_at timestamptz NOT NULL
);

-- Versions have compact integer IDs: build manifests and the usage
-- summary refer to versions by them (DESIGN §9.1).
CREATE TABLE catalog.versions (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    package_purl  text        NOT NULL REFERENCES catalog.packages (purl),
    version       text        NOT NULL,
    first_seen_at timestamptz NOT NULL,
    UNIQUE (package_purl, version)
);

CREATE TABLE catalog.artifacts (
    version_id    bigint      NOT NULL REFERENCES catalog.versions (id),
    filename      text        NOT NULL,
    first_seen_at timestamptz NOT NULL,
    PRIMARY KEY (version_id, filename)
);

-- +goose Down
DROP SCHEMA catalog CASCADE;
