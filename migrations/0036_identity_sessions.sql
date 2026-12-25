-- People's sessions (M9b, ADR-0020): a session token stands for a user
-- of the users file until it expires or they sign out. Only the token's
-- SHA-256 hash is kept. Ended and expired sessions stay, as a record of
-- who signed in; they are small.

-- +goose Up
CREATE TABLE identity.sessions (
    id         uuid        PRIMARY KEY,
    hash       bytea       NOT NULL UNIQUE,
    user_name  text        NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    ended_at   timestamptz,
    CHECK (expires_at > created_at)
);

-- +goose Down
DROP TABLE identity.sessions;
