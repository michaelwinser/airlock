-- Signed snapshots issued to edges (DESIGN §8.2, §9 policy.snapshots).
-- A revision is issued only when the content changes; each row keeps the
-- envelope exactly as signed, so every replica serves the same bytes.

-- +goose Up
CREATE SCHEMA policy;

CREATE TABLE policy.snapshots (
    revision  bigint      PRIMARY KEY,
    issued_at timestamptz NOT NULL,
    digest    bytea       NOT NULL, -- SHA-256 of the content, without revision and time
    envelope  bytea       NOT NULL  -- the signed envelope, as served
);

-- +goose Down
DROP SCHEMA policy CASCADE;
