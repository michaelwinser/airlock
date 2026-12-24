-- An artifact's path: where package clients fetched it from the edge,
-- which is where the engine serves it. Edges fetch it from there to have
-- it scanned again (DESIGN §7.6). Empty until an edge reports one (M7).

-- +goose Up
ALTER TABLE catalog.artifacts
    ADD COLUMN path    text        NOT NULL DEFAULT '',
    ADD COLUMN path_at timestamptz;

-- +goose Down
ALTER TABLE catalog.artifacts DROP COLUMN path_at, DROP COLUMN path;
