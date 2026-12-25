-- The identity module's published views (ARCH-MOD-4), for reports. They
-- are a stable contract, documented in the identity package (internal/cp/identity):
-- columns are only ever added.

-- +goose Up
CREATE VIEW identity.pv_projects AS
SELECT id, path, created_at FROM identity.projects;

CREATE VIEW identity.pv_builds AS
SELECT id, project_id, external_id AS name, created_at FROM identity.builds;

-- +goose Down
DROP VIEW identity.pv_builds;
DROP VIEW identity.pv_projects;
