-- Rehydrated archive months (M9a, docs/archive.md): an archived month
-- loaded back into its own table, ledger.rehydrated_YYYY_MM, for
-- forensic queries, and dropped when it expires. The archive file is
-- kept; dropping the copy deletes nothing that is not also archived.

-- +goose Up
CREATE TABLE ledger.rehydrations (
    period       date        PRIMARY KEY REFERENCES ledger.archive_segments (period),
    state        text        NOT NULL CHECK (state IN ('queued', 'loading', 'ready', 'failed')),
    rows         bigint      NOT NULL DEFAULT 0,
    error        text        NOT NULL DEFAULT '',
    requested_by text        NOT NULL,
    requested_at timestamptz NOT NULL,
    ready_at     timestamptz,
    expires_at   timestamptz NOT NULL
);

-- +goose Down
DROP TABLE ledger.rehydrations;
