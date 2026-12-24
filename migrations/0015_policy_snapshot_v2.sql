-- Snapshot v2 (DESIGN §7.4). Each revision is kept in both forms: v2 for
-- edges that ask for it, v1 (identity only) for edges from before M4.
-- decision_seq is the last decision event the revision's compile saw, so
-- `airlockctl why` can tell which revision first carried a decision.
-- Snapshot parts are pieces served on their own by digest, such as the
-- advisory index; they are derived from other tables and only the latest
-- few are kept.

-- +goose Up
ALTER TABLE policy.snapshots ADD COLUMN envelope_v1 bytea;  -- NULL for revisions issued before M4
ALTER TABLE policy.snapshots ADD COLUMN decision_seq bigint; -- NULL before M4, or if no decision existed

CREATE TABLE policy.snapshot_parts (
    digest     text        PRIMARY KEY,                -- hex SHA-256 of the part's JSON
    kind       text        NOT NULL CHECK (kind IN ('advisories')),
    size       bigint      NOT NULL,                   -- bytes of JSON
    gz         bytea       NOT NULL,                   -- the JSON, gzip-compressed, as served
    created_at timestamptz NOT NULL
);
CREATE INDEX snapshot_parts_latest ON policy.snapshot_parts (kind, created_at DESC);

-- +goose Down
DROP TABLE policy.snapshot_parts;
ALTER TABLE policy.snapshots DROP COLUMN decision_seq;
ALTER TABLE policy.snapshots DROP COLUMN envelope_v1;
