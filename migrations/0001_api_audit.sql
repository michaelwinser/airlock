-- The audit log (ARCH-SEC-6): one row per control-plane mutation, written
-- by the api module in the same transaction as the change. Append-only
-- (ARCH-DATA-4).

-- +goose Up
CREATE SCHEMA audit;

CREATE TABLE audit.log (
    id     uuid        PRIMARY KEY,
    at     timestamptz NOT NULL,
    actor  text        NOT NULL,
    action text        NOT NULL,
    target text        NOT NULL,
    before jsonb,
    after  jsonb
);

CREATE INDEX log_at ON audit.log (at);

-- +goose Down
DROP SCHEMA audit CASCADE;
