-- Waivers (DESIGN §7.5): a justified, expiring exception to named rules
-- for a version, or for every version of a package. Rows are kept after
-- they expire or are revoked; changes are audited.

-- +goose Up
CREATE TABLE policy.waivers (
    id               uuid        PRIMARY KEY,         -- shown as w_<ULID>
    purl             text        NOT NULL,            -- versioned, or versionless for every version of the package
    rules            text[]      NOT NULL CHECK (cardinality(rules) > 0), -- rule IDs, policy/rule
    reason           text        NOT NULL,
    created_by       text        NOT NULL,            -- the name given; asserted until M9
    created_at       timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    revoked_by       text,
    revoked_at       timestamptz,
    expiring_sent_at timestamptz,                     -- when waiver.expiring was sent
    expired_at       timestamptz,                     -- when the expiry was processed
    CHECK (expires_at > created_at)
);
CREATE INDEX waivers_active ON policy.waivers (purl) WHERE revoked_at IS NULL AND expired_at IS NULL;
CREATE INDEX waivers_due ON policy.waivers (expires_at) WHERE revoked_at IS NULL AND expired_at IS NULL;

-- +goose Down
DROP TABLE policy.waivers;
