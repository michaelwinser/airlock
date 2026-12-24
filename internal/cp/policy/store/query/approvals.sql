-- name: OpenApprovals :many
-- Opens a request for each version that has none; returns those opened.
INSERT INTO policy.approval_requests (id, version_id, purl, state, rules, groups, opened_at)
SELECT unnest(@ids::uuid[]), unnest(@version_ids::bigint[]), unnest(@purls::text[]), 'open',
       string_to_array(unnest(@rules::text[]), ' '), string_to_array(unnest(@groups::text[]), ' '), @opened_at
ON CONFLICT (version_id) DO NOTHING
RETURNING *;

-- name: RequestApproval :one
-- Opens a request for a version someone asks for, or records their name
-- and reason on the one already open. A decided request is left as it is.
INSERT INTO policy.approval_requests (id, version_id, purl, state, rules, groups, requested_by, reason, opened_at)
VALUES (@id, @version_id, @purl, 'open', '{}', '{}', @requested_by, @reason, @opened_at)
ON CONFLICT (version_id) DO UPDATE SET requested_by = EXCLUDED.requested_by, reason = EXCLUDED.reason
    WHERE policy.approval_requests.state = 'open'
RETURNING *;

-- name: ApprovalByVersion :one
SELECT * FROM policy.approval_requests WHERE version_id = $1;

-- name: ApprovalByPURL :one
SELECT * FROM policy.approval_requests WHERE purl = $1;

-- name: ApprovalByID :one
SELECT * FROM policy.approval_requests WHERE id = $1;


-- name: DecideApproval :one
UPDATE policy.approval_requests SET state = @state, decided_by = @decided_by, decided_reason = @decided_reason, decided_at = @decided_at
WHERE id = @id
RETURNING *;

-- name: ListApprovals :many
-- Requests in a state, oldest first (IDs are ULIDs), after a cursor.
SELECT * FROM policy.approval_requests
WHERE state = @state AND id > @after::uuid
ORDER BY id
LIMIT @lim;

-- name: DecidedApprovals :many
-- Approved and denied versions, for decisions and the snapshot.
SELECT version_id, purl, state, decided_by, decided_reason FROM policy.approval_requests
WHERE state IN ('approved', 'denied') ORDER BY purl;

-- name: ApprovalsOf :many
SELECT version_id, state FROM policy.approval_requests WHERE version_id = ANY(@version_ids::bigint[]) AND state IN ('approved', 'denied');
