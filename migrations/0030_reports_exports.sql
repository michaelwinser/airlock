-- The reports module (DESIGN §4.3): exports (M9a). An export is a job
-- that writes a dataset to storage (storage.url, ADR-0019); its files are
-- listed here once written, and downloaded through signed links.

-- +goose Up
CREATE SCHEMA reports;

CREATE TABLE reports.exports (
    id          uuid        PRIMARY KEY,                 -- shown as exp_<ULID>
    dataset     text        NOT NULL,
    format      text        NOT NULL CHECK (format IN ('csv', 'jsonl')),
    project_id  uuid,                                    -- identity's project, when limited to one
    project     text        NOT NULL DEFAULT '',         -- its path, as asked
    since       timestamptz,
    until       timestamptz,
    state       text        NOT NULL CHECK (state IN ('queued', 'running', 'done', 'failed')),
    error       text        NOT NULL DEFAULT '',
    files       jsonb       NOT NULL DEFAULT '[]',       -- [{name, key, rows, bytes, sha256}]
    by_actor    text        NOT NULL,
    created_at  timestamptz NOT NULL,
    finished_at timestamptz
);
CREATE INDEX exports_created ON reports.exports (created_at DESC);

-- +goose Down
DROP SCHEMA reports CASCADE;
