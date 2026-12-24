-- The jobs queue (DESIGN §4.3, ARCH-ASYNC-1..3): durable background work,
-- claimed with SELECT ... FOR UPDATE SKIP LOCKED. A job's row is work in
-- progress, not a fact: it is deleted when the job succeeds. A job that
-- runs out of attempts stays, as 'dead', for operators to see.

-- +goose Up
CREATE SCHEMA jobs;

CREATE TABLE jobs.queue (
    id           uuid        PRIMARY KEY,
    kind         text        NOT NULL,
    key          text,                             -- idempotency key: one queued job per (kind, key)
    payload      jsonb       NOT NULL DEFAULT '{}',
    state        text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'dead')),
    run_at       timestamptz NOT NULL,             -- not before
    attempts     integer     NOT NULL DEFAULT 0,   -- claims so far; also the claim's fencing token
    locked_until timestamptz,                      -- a claim's lease; expired means its worker died
    rerun        boolean     NOT NULL DEFAULT false, -- enqueued again while running: run once more
    last_error   text,
    created_at   timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL
);

CREATE UNIQUE INDEX queue_key ON jobs.queue (kind, key) WHERE key IS NOT NULL AND state = 'queued';
CREATE INDEX queue_due ON jobs.queue (run_at) WHERE state = 'queued';

-- Periodic schedules. The replica holding the scheduler lock enqueues each
-- due schedule's job and moves next_at on (ARCH-ASYNC-2).
CREATE TABLE jobs.schedules (
    name    text        PRIMARY KEY,               -- the job kind
    next_at timestamptz NOT NULL
);

-- +goose Down
DROP SCHEMA jobs CASCADE;
