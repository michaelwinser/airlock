-- M5 (ADR-0016): the lockfiles and SBOMs builds declared, beside the
-- versions they fetched. IDs of projects, builds and versions carry no
-- foreign keys across modules (ARCH-MOD-3).

-- +goose Up
-- A declared file, named by its SHA-256; the file itself is not kept. It
-- arrives in parts: it is complete when parts_seen has all of them.
CREATE TABLE ledger.declared_files (
    build_id    uuid        NOT NULL,
    sha256      text        NOT NULL,
    project_id  uuid        NOT NULL,
    file        text        NOT NULL,
    ecosystem   text        NOT NULL,
    bytes       bigint      NOT NULL,
    parts       integer     NOT NULL CHECK (parts BETWEEN 1 AND 100),
    parts_seen  integer[]   NOT NULL,
    declared_at timestamptz NOT NULL, -- when the edge received its first part
    received_at timestamptz NOT NULL,
    PRIMARY KEY (build_id, sha256)
);

CREATE INDEX declared_files_project ON ledger.declared_files (project_id, declared_at);

-- The versions a declared file names.
CREATE TABLE ledger.declared_components (
    build_id   uuid   NOT NULL,
    sha256     text   NOT NULL,
    version_id bigint NOT NULL,
    scope      text   NOT NULL, -- '' when the file does not say
    PRIMARY KEY (build_id, sha256, version_id)
);

CREATE INDEX declared_components_version ON ledger.declared_components (version_id);

-- +goose Down
DROP TABLE ledger.declared_components;
DROP TABLE ledger.declared_files;
