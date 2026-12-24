-- M5 (ADR-0016): what a CI job said about its build. One row per build
-- and field (commit, branch, pipeline_url, started_at, finished_at; times
-- in RFC 3339). The newest build.metadata event that set a field wins,
-- whatever order events arrive in.

-- +goose Up
CREATE TABLE identity.build_metadata (
    build_id uuid        NOT NULL REFERENCES identity.builds (id),
    field    text        NOT NULL CHECK (field IN ('commit', 'branch', 'pipeline_url', 'started_at', 'finished_at')),
    value    text        NOT NULL,
    at       timestamptz NOT NULL, -- when the edge received the event that set it
    PRIMARY KEY (build_id, field)
);

-- The latest build on a branch.
CREATE INDEX build_metadata_branch ON identity.build_metadata (value, build_id) WHERE field = 'branch';

-- +goose Down
DROP TABLE identity.build_metadata;
