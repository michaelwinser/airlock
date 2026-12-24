-- name: DecisionsOf :many
-- The decisions of versions, locked: deciding them again updates them.
SELECT * FROM policy.decisions WHERE version_id = ANY(@version_ids::bigint[]) ORDER BY version_id FOR UPDATE;

-- name: InsertDecision :exec
INSERT INTO policy.decisions (id, version_id, purl, state, shadow_state, matches, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $7);

-- name: UpdateDecision :exec
UPDATE policy.decisions SET state = $2, shadow_state = $3, matches = $4, updated_at = $5 WHERE id = $1;

-- name: InsertDecisionEvent :exec
INSERT INTO policy.decision_events (decision_id, from_state, to_state, from_shadow, to_shadow, matches, cause, at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: Decision :one
SELECT * FROM policy.decisions WHERE id = $1;

-- name: DecisionByPurl :one
SELECT * FROM policy.decisions WHERE purl = $1;

-- name: DecisionEvents :many
SELECT * FROM policy.decision_events WHERE decision_id = $1 ORDER BY seq;

-- name: LastDecisionSeq :one
SELECT COALESCE(max(seq), 0)::bigint FROM policy.decision_events;

-- name: RefusedDecisions :many
SELECT id, purl, state, matches FROM policy.decisions WHERE state IN ('pending', 'denied') ORDER BY purl;

-- name: FirstSnapshotWith :one
-- The first revision whose compile saw decision event @seq.
SELECT revision, issued_at FROM policy.snapshots WHERE decision_seq >= @seq::bigint ORDER BY revision LIMIT 1;

-- name: DecisionsByVersions :many
SELECT * FROM policy.decisions WHERE version_id = ANY(@version_ids::bigint[]) ORDER BY version_id;
