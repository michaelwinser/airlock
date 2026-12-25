-- name: Enqueue :exec
-- A keyed job already queued is not duplicated: its payload and run_at
-- are refreshed, and, if a worker holds it, it runs once more afterwards,
-- so a change that arrives mid-run is never missed.
INSERT INTO jobs.queue (id, kind, key, payload, run_at, created_at, updated_at)
VALUES (@id, @kind, sqlc.narg(key), @payload, @run_at, @now, @now)
ON CONFLICT (kind, key) WHERE key IS NOT NULL AND state = 'queued' DO UPDATE
SET payload = EXCLUDED.payload,
    run_at = LEAST(jobs.queue.run_at, EXCLUDED.run_at),
    rerun = jobs.queue.locked_until IS NOT NULL AND jobs.queue.locked_until > @now,
    updated_at = @now;

-- name: Claim :one
-- Takes the next due job of the given kinds and leases it until
-- locked_until. attempts, incremented here, fences the claim: a worker
-- whose lease expired cannot complete or fail a job another has claimed.
UPDATE jobs.queue SET attempts = attempts + 1, locked_until = @locked_until, rerun = false, updated_at = @now
WHERE id = (
    SELECT q.id FROM jobs.queue q
    WHERE q.state = 'queued' AND q.run_at <= @now
      AND (q.locked_until IS NULL OR q.locked_until <= @now)
      AND q.kind = ANY(@kinds::text[])
    ORDER BY q.run_at
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
RETURNING id, kind, key, payload, attempts;

-- name: Complete :one
-- Deletes a finished job, unless it was enqueued again while running,
-- in which case it is released to run once more. Returns false if the
-- claim was lost.
WITH done AS (
    DELETE FROM jobs.queue WHERE jobs.queue.id = @job_id AND jobs.queue.attempts = @attempt AND NOT rerun RETURNING 1
), again AS (
    UPDATE jobs.queue SET locked_until = NULL, attempts = 0, rerun = false, last_error = NULL, updated_at = @now
    WHERE jobs.queue.id = @job_id AND jobs.queue.attempts = @attempt AND rerun RETURNING 1
)
SELECT EXISTS (SELECT 1 FROM done UNION ALL SELECT 1 FROM again)::boolean;

-- name: Retry :execrows
-- Releases a failed claim to run again at run_at.
UPDATE jobs.queue SET locked_until = NULL, run_at = @run_at, last_error = @last_error, updated_at = @now
WHERE jobs.queue.id = @job_id AND jobs.queue.attempts = @attempt;

-- name: Release :execrows
-- Gives up a claim without counting it as a failure (the worker is
-- shutting down), so that another worker can claim the job at once rather
-- than after the lease.
UPDATE jobs.queue SET locked_until = NULL, updated_at = @now
WHERE jobs.queue.id = @job_id AND jobs.queue.attempts = @attempt;

-- name: Bury :execrows
-- A job out of attempts becomes dead: kept for operators, never run.
UPDATE jobs.queue SET state = 'dead', locked_until = NULL, last_error = @last_error, updated_at = @now
WHERE jobs.queue.id = @job_id AND jobs.queue.attempts = @attempt;

-- name: Counts :many
SELECT kind, state, count(*)::bigint AS jobs FROM jobs.queue GROUP BY kind, state ORDER BY kind, state;

-- name: LockScheduler :one
-- One replica schedules at a time (ARCH-ASYNC-2); the lock ends with the transaction.
SELECT pg_try_advisory_xact_lock(hashtextextended('jobs.schedules', 0));

-- name: EnsureSchedule :exec
-- Adds a schedule, due now. One already there is brought forward to
-- latest if it is due later, so shortening an interval takes effect at
-- once rather than after the old interval.
INSERT INTO jobs.schedules (name, next_at) VALUES (@name, @next_at)
ON CONFLICT (name) DO UPDATE SET next_at = LEAST(jobs.schedules.next_at, @latest::timestamptz);

-- name: DueSchedules :many
SELECT name FROM jobs.schedules WHERE next_at <= @now AND name = ANY(@names::text[]) ORDER BY name FOR UPDATE;

-- name: SetScheduleNext :exec
UPDATE jobs.schedules SET next_at = @next_at WHERE name = @name;
