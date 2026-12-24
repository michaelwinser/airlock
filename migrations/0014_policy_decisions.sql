-- Decisions (DESIGN §7.3, §7.4, §9 policy.decisions, ADR-0006): the
-- policy module's verdict on each catalog version, and every change to it.
-- Only the policy module writes them (ARCH-POL-2).

-- +goose Up
CREATE TABLE policy.decisions (
    id           uuid        PRIMARY KEY,            -- shown as d_<ULID>
    version_id   bigint      NOT NULL UNIQUE,        -- catalog.versions.id (another module's: no foreign key, ARCH-MOD-3)
    purl         text        NOT NULL,               -- the versioned package URL, such as pkg:npm/x@1.2.3
    state        text        NOT NULL CHECK (state IN ('allowed', 'denied')),
    shadow_state text        NOT NULL CHECK (shadow_state IN ('allowed', 'denied')), -- with monitor rules enforced too
    matches      jsonb       NOT NULL,               -- the rules that matched (internal/shared/rules.Match)
    created_at   timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL
);
CREATE INDEX decisions_purl ON policy.decisions (purl);
CREATE INDEX decisions_denied ON policy.decisions (purl) WHERE state = 'denied';

-- One row per change of a decision's state, shadow state or matches.
-- seq orders them across decisions, so a snapshot can record the last one
-- it includes. Rows are facts: never updated or deleted (ARCH-DATA-4).
CREATE TABLE policy.decision_events (
    seq          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    decision_id  uuid        NOT NULL REFERENCES policy.decisions (id),
    from_state   text,                                -- NULL when the decision was created
    to_state     text        NOT NULL,
    from_shadow  text,
    to_shadow    text        NOT NULL,
    matches      jsonb       NOT NULL,
    cause        text        NOT NULL,                -- what made the policy module decide again
    at           timestamptz NOT NULL
);
CREATE INDEX decision_events_decision ON policy.decision_events (decision_id, seq);

-- +goose Down
DROP TABLE policy.decision_events;
DROP TABLE policy.decisions;
