-- Org-wide identity settings (DESIGN §5, "Strictness options"), delivered
-- to edges in the snapshot.

-- +goose Up
ALTER TABLE identity.orgs
    ADD COLUMN require_registered_project boolean NOT NULL DEFAULT false,
    ADD COLUMN settings_updated_at        timestamptz;

-- +goose Down
ALTER TABLE identity.orgs
    DROP COLUMN require_registered_project,
    DROP COLUMN settings_updated_at;
