-- Pending decisions (DESIGN §7.5, ADR-0017): a version an approval rule
-- matches waits for approval. Edges are given pending versions with the
-- denied ones.

-- +goose Up
ALTER TABLE policy.decisions DROP CONSTRAINT decisions_state_check;
ALTER TABLE policy.decisions ADD CONSTRAINT decisions_state_check CHECK (state IN ('allowed', 'pending', 'denied'));
ALTER TABLE policy.decisions DROP CONSTRAINT decisions_shadow_state_check;
ALTER TABLE policy.decisions ADD CONSTRAINT decisions_shadow_state_check CHECK (shadow_state IN ('allowed', 'pending', 'denied'));
DROP INDEX policy.decisions_denied;
CREATE INDEX decisions_refused ON policy.decisions (purl) WHERE state IN ('pending', 'denied');

-- +goose Down
DROP INDEX policy.decisions_refused;
CREATE INDEX decisions_denied ON policy.decisions (purl) WHERE state = 'denied';
ALTER TABLE policy.decisions DROP CONSTRAINT decisions_shadow_state_check;
ALTER TABLE policy.decisions ADD CONSTRAINT decisions_shadow_state_check CHECK (shadow_state IN ('allowed', 'denied'));
ALTER TABLE policy.decisions DROP CONSTRAINT decisions_state_check;
ALTER TABLE policy.decisions ADD CONSTRAINT decisions_state_check CHECK (state IN ('allowed', 'denied'));
