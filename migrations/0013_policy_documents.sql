-- Policy documents (DESIGN §7.1, §7.4, §9 policy.policies). Each apply or
-- delete adds a revision of that policy; rows are never changed, so the
-- history of every policy is kept. A policy is in force if its latest
-- revision has a source; a delete is a revision without one.

-- +goose Up
CREATE TABLE policy.policies (
    name       text        NOT NULL,
    revision   bigint      NOT NULL CHECK (revision > 0), -- per policy, from 1
    source     text,                                     -- the YAML as applied; NULL for a delete
    fail_mode  text        CHECK (fail_mode IN ('closed', 'open')),
    rules      jsonb,                                    -- compiled rules (internal/shared/rules.Rule)
    applied_by text        NOT NULL,
    applied_at timestamptz NOT NULL,
    PRIMARY KEY (name, revision),
    CHECK ((source IS NULL) = (rules IS NULL) AND (source IS NULL) = (fail_mode IS NULL))
);

-- +goose Down
DROP TABLE policy.policies;
