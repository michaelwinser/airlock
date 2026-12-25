-- The archive sweep's queries (internal/cp/ledger/archive).

-- name: EventPartitions :many
-- The monthly partitions of usage_events, by name (usage_events_YYYY_MM).
SELECT c.relname::text AS name
FROM pg_catalog.pg_inherits i
JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
JOIN pg_catalog.pg_namespace n ON n.oid = p.relnamespace
WHERE n.nspname = 'ledger' AND p.relname = 'usage_events'
ORDER BY 1;

-- name: ArchivePage :many
-- One month's events in ID order, a page after @after_id.
SELECT id, at, received_at, edge_id, identity, project_id, build_id, ecosystem, kind, purl, version, version_id,
       filename, status, cache, bytes, duration_ms, coalesce(host(source_ip), '')::text AS source_ip, user_agent, request_id
FROM ledger.usage_events
WHERE at >= @month_start AND at < @month_end AND id > @after_id
ORDER BY id
LIMIT @lim;

-- name: CountMonth :one
SELECT count(*) FROM ledger.usage_events WHERE at >= @month_start AND at < @month_end;

-- name: ArchiveSegment :one
SELECT period, key, rows, bytes, sha256, ids_sha256, archived_at FROM ledger.archive_segments WHERE period = @period;

-- name: ArchiveSegments :many
SELECT period, key, rows, bytes, sha256, ids_sha256, archived_at FROM ledger.archive_segments ORDER BY period;

-- name: InsertArchiveSegment :exec
INSERT INTO ledger.archive_segments (period, key, rows, bytes, sha256, ids_sha256, archived_at)
VALUES (@period, @key, @rows, @bytes, @sha256, @ids_sha256, @archived_at);

-- name: Rehydrations :many
SELECT period, state, rows, error, requested_by, requested_at, ready_at, expires_at FROM ledger.rehydrations ORDER BY period;

-- name: Rehydration :one
SELECT period, state, rows, error, requested_by, requested_at, ready_at, expires_at FROM ledger.rehydrations WHERE period = @period;

-- name: RequestRehydration :one
-- Queues a load, or extends a month that is loading or loaded; returns
-- whether a load is needed.
INSERT INTO ledger.rehydrations (period, state, requested_by, requested_at, expires_at)
VALUES (@period, 'queued', @requested_by, @requested_at, @expires_at)
ON CONFLICT (period) DO UPDATE SET
    expires_at   = GREATEST(ledger.rehydrations.expires_at, EXCLUDED.expires_at),
    requested_by = EXCLUDED.requested_by,
    requested_at = EXCLUDED.requested_at,
    state        = CASE WHEN ledger.rehydrations.state = 'failed' THEN 'queued' ELSE ledger.rehydrations.state END,
    error        = CASE WHEN ledger.rehydrations.state = 'failed' THEN '' ELSE ledger.rehydrations.error END
RETURNING state = 'queued' AS load;

-- name: SetRehydrationState :exec
UPDATE ledger.rehydrations SET state = @state, rows = @rows, error = @error, ready_at = sqlc.narg(ready_at) WHERE period = @period;

-- name: ExpiredRehydrations :many
SELECT period FROM ledger.rehydrations WHERE expires_at <= @now ORDER BY period;

-- name: DeleteRehydration :exec
DELETE FROM ledger.rehydrations WHERE period = @period;
