-- Release data (DESIGN §7.5, ADR-0017): each version's publish time, read
-- from upstream, and versions the catalog learned of from upstream before
-- any edge served them, so policy decides new releases ahead of use.

-- +goose Up
-- last_seen_at is when an edge last served the package, kept to within an
-- hour: the releases job polls packages used within upstream.window.
-- releases_polled_at is when the job last read the package's releases.
ALTER TABLE catalog.packages
    ADD COLUMN last_seen_at       timestamptz,
    ADD COLUMN releases_polled_at timestamptz;
UPDATE catalog.packages SET last_seen_at = first_seen_at;
ALTER TABLE catalog.packages ALTER COLUMN last_seen_at SET NOT NULL;
CREATE INDEX packages_last_seen ON catalog.packages (last_seen_at);

-- published_at is NULL while unknown. source says how the catalog learned
-- of the version: an edge served it (usage), or the releases job read it
-- from upstream (upstream). first_seen_at is when it entered the catalog.
ALTER TABLE catalog.versions
    ADD COLUMN published_at timestamptz,
    ADD COLUMN source       text NOT NULL DEFAULT 'usage' CHECK (source IN ('usage', 'upstream'));

-- +goose Down
ALTER TABLE catalog.versions DROP COLUMN source, DROP COLUMN published_at;
DROP INDEX catalog.packages_last_seen;
ALTER TABLE catalog.packages DROP COLUMN releases_polled_at, DROP COLUMN last_seen_at;
