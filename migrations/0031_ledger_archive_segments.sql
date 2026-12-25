-- The ledger archive (DESIGN §9.1, M9a): the sweep moves each month of
-- raw usage events past ledger.hot to storage as Parquet, verifies the
-- file, records it here and drops the month's partition, in one
-- transaction with the record. Rows are facts (ARCH-DATA-4).

-- +goose Up
CREATE TABLE ledger.archive_segments (
    period      date        PRIMARY KEY,  -- the month's first day (UTC)
    key         text        NOT NULL,     -- where storage keeps the file
    rows        bigint      NOT NULL,
    bytes       bigint      NOT NULL,
    sha256      text        NOT NULL,     -- hex, of the file
    ids_sha256  text        NOT NULL,     -- hex, of the event IDs in ID order: what verifying compares
    archived_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE ledger.archive_segments;
