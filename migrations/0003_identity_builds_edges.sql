-- Builds, observed projects, and edge principals with their tokens
-- (DESIGN §5.1, §5.4, §9).

-- +goose Up

-- A project exists once it is registered or once a build names it.
-- registered_at is set by registration only; observed projects have none.
ALTER TABLE identity.projects ADD COLUMN registered_at timestamptz;
UPDATE identity.projects SET registered_at = created_at;

-- Builds are created on first sight of <project>~<build>.
CREATE TABLE identity.builds (
    id          uuid        PRIMARY KEY,
    project_id  uuid        NOT NULL REFERENCES identity.projects (id),
    external_id text        NOT NULL,
    created_at  timestamptz NOT NULL,
    UNIQUE (project_id, external_id)
);

-- Principals that authenticate to the control plane. In M2 only edges.
CREATE TABLE identity.principals (
    id          uuid        PRIMARY KEY,
    kind        text        NOT NULL CHECK (kind IN ('edge')),
    name        text        NOT NULL,
    created_at  timestamptz NOT NULL,
    disabled_at timestamptz,
    UNIQUE (kind, name)
);

-- Tokens are stored as SHA-256 hashes only (DESIGN §5.3).
CREATE TABLE identity.tokens (
    id           uuid        PRIMARY KEY,
    principal_id uuid        NOT NULL REFERENCES identity.principals (id),
    hash         bytea       NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    last_used_at timestamptz
);

CREATE INDEX tokens_principal ON identity.tokens (principal_id);

-- +goose Down
DROP TABLE identity.tokens;
DROP TABLE identity.principals;
DROP TABLE identity.builds;
ALTER TABLE identity.projects DROP COLUMN registered_at;
