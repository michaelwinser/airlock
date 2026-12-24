-- Finding groups (DESIGN §6.8): OSV often reports one vulnerability under
-- several IDs, such as a RUSTSEC and a GHSA advisory that alias each
-- other. Findings of one version whose advisories share an ID (their own
-- or an alias) form one group, and reports and webhooks show each group
-- once. group_id is the ID of the group's oldest finding; matching keeps
-- it current. NULL means not grouped yet: findings from before this
-- migration, which the control plane groups at startup by matching every
-- catalog version again (vuln.match_all).
--
-- Aliases are indexed so an advisory can be looked up by any of its IDs,
-- such as a CVE.

-- +goose Up
ALTER TABLE vuln.findings ADD COLUMN group_id uuid;
CREATE INDEX findings_group ON vuln.findings (group_id);
CREATE INDEX findings_ungrouped ON vuln.findings (id) WHERE group_id IS NULL;
CREATE INDEX advisories_aliases ON vuln.advisories USING gin (aliases);

-- +goose Down
DROP INDEX vuln.advisories_aliases;
DROP INDEX vuln.findings_ungrouped;
DROP INDEX vuln.findings_group;
ALTER TABLE vuln.findings DROP COLUMN group_id;
