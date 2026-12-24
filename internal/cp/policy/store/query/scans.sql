-- name: InsertScanVerdict :execrows
INSERT INTO policy.scan_verdicts (id, purl, scanner, outcome, reason, findings, filename, edge_id, at)
VALUES (@id, @purl, @scanner, @outcome, @reason, @findings, @filename, @edge_id, @at)
ON CONFLICT (id) DO NOTHING;

-- name: ScanVerdictsOf :many
-- A version's verdicts, newest first.
SELECT * FROM policy.scan_verdicts WHERE purl = @purl ORDER BY at DESC, id DESC LIMIT 100;
