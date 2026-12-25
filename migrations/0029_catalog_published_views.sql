-- The catalog module's published views (ARCH-MOD-4), for reports. They
-- are a stable contract, documented in the catalog package
-- (internal/cp/catalog): columns are only ever added.

-- +goose Up
CREATE VIEW catalog.pv_versions AS
SELECT v.id, v.package_purl AS purl, p.ecosystem, v.version, v.first_seen_at, v.published_at, v.source
FROM catalog.versions v
JOIN catalog.packages p ON p.purl = v.package_purl;

-- +goose Down
DROP VIEW catalog.pv_versions;
