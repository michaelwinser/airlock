-- Licences (M9a): each version's licence as its registry declares it,
-- read by the releases job (DESIGN §7.5) where the registry gives one per
-- version (npm, Cargo, RubyGems). Empty while unknown. Adding a column
-- with a constant default does not rewrite the table (ARCH-DATA-3).

-- +goose Up
ALTER TABLE catalog.versions ADD COLUMN license text NOT NULL DEFAULT '';

-- The published view gains it, at the end (ARCH-MOD-4: columns are only
-- ever added).
CREATE OR REPLACE VIEW catalog.pv_versions AS
SELECT v.id, v.package_purl AS purl, p.ecosystem, v.version, v.first_seen_at, v.published_at, v.source, v.license
FROM catalog.versions v
JOIN catalog.packages p ON p.purl = v.package_purl;

-- +goose Down
DROP VIEW catalog.pv_versions;
CREATE VIEW catalog.pv_versions AS
SELECT v.id, v.package_purl AS purl, p.ecosystem, v.version, v.first_seen_at, v.published_at, v.source
FROM catalog.versions v
JOIN catalog.packages p ON p.purl = v.package_purl;
ALTER TABLE catalog.versions DROP COLUMN license;
