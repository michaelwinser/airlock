-- The identity module's schema (DESIGN §9): organizations and the project
-- registry. Builds and edge principals arrive with their first users.

-- +goose Up
CREATE SCHEMA identity;

-- One organization until multi-org exists; policy is org-wide (PRD D1).
CREATE TABLE identity.orgs (
    id         uuid        PRIMARY KEY,
    name       text        NOT NULL UNIQUE,
    created_at timestamptz NOT NULL
);

INSERT INTO identity.orgs (id, name, created_at)
VALUES ('00000000-0000-0000-0000-000000000001', 'default', now());

-- Registered projects. A project's path is the name clients assert
-- (DESIGN §5.1), validated by internal/shared/identity.
CREATE TABLE identity.projects (
    id         uuid        PRIMARY KEY,
    org_id     uuid        NOT NULL REFERENCES identity.orgs (id),
    path       text        NOT NULL UNIQUE,
    created_at timestamptz NOT NULL
);

-- +goose Down
DROP SCHEMA identity CASCADE;
