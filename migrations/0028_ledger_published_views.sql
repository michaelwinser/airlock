-- The ledger module's published views (ARCH-MOD-4), for reports and
-- exports. They are a stable contract, documented in
-- the ledger package (internal/cp/ledger): columns are only ever added. Source IPs and
-- user agents are left out: they identify people and machines, and stay
-- behind the ledger's own API.

-- +goose Up
CREATE VIEW ledger.pv_usage_events AS
SELECT id, at, edge_id, identity, project_id, build_id, ecosystem, kind, purl, version, version_id,
       filename, status, cache, bytes, duration_ms, request_id
FROM ledger.usage_events;

CREATE VIEW ledger.pv_usage_summary AS
SELECT project_id, version_id, first_seen, last_seen, build_count, last_build_id
FROM ledger.usage_summary;

-- +goose Down
DROP VIEW ledger.pv_usage_summary;
DROP VIEW ledger.pv_usage_events;
