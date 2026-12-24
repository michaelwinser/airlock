-- Approval requests (DESIGN §7.5, ADR-0017): one per catalog version,
-- opened when a decision becomes pending or when someone asks for the
-- version, and decided by an approver. Approving satisfies the version's
-- approval rules and lifts its cooldown; denying makes them deny it.
-- Changes are audited; the row holds the latest.

-- +goose Up
CREATE TABLE policy.approval_requests (
    id             uuid        PRIMARY KEY,          -- shown as apr_<ULID>
    version_id     bigint      NOT NULL UNIQUE,      -- catalog.versions.id (another module's: no foreign key, ARCH-MOD-3)
    purl           text        NOT NULL,             -- the versioned package URL
    state          text        NOT NULL CHECK (state IN ('open', 'approved', 'denied')),
    rules          text[]      NOT NULL,             -- the approval rules that wanted it when it was opened
    groups         text[]      NOT NULL,             -- who those rules want to approve
    requested_by   text,                             -- the name someone gave asking for it; NULL when a decision opened it
    reason         text,                             -- why they asked
    opened_at      timestamptz NOT NULL,
    decided_by     text,                             -- the name the approver gave
    decided_reason text,
    decided_at     timestamptz,
    CHECK ((state = 'open') = (decided_at IS NULL))
);
CREATE INDEX approval_requests_open ON policy.approval_requests (opened_at) WHERE state = 'open';
CREATE INDEX approval_requests_purl ON policy.approval_requests (purl);

-- +goose Down
DROP TABLE policy.approval_requests;
