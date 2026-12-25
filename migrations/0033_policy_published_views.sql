-- The policy module's published views (ARCH-MOD-4), for reports and
-- exports. They are a stable contract, documented in the policy package
-- (internal/cp/policy): columns are only ever added.

-- +goose Up
CREATE VIEW policy.pv_decisions AS
SELECT id, version_id, purl, state, shadow_state,
       ARRAY(SELECT DISTINCT m->>'rule' FROM jsonb_array_elements(CASE WHEN jsonb_typeof(matches) = 'array' THEN matches ELSE '[]' END) m ORDER BY 1)::text[] AS rules,
       created_at, updated_at,
       coalesce((SELECT max(e.at) FROM policy.decision_events e
                 WHERE e.decision_id = d.id AND e.to_state = d.state AND e.from_state IS DISTINCT FROM e.to_state), created_at) AS state_since
FROM policy.decisions d;

-- +goose Down
DROP VIEW policy.pv_decisions;
