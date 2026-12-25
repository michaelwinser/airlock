-- name: InsertScanVerdict :execrows
INSERT INTO policy.scan_verdicts (id, purl, scanner, outcome, reason, findings, filename, edge_id, at)
VALUES (@id, @purl, @scanner, @outcome, @reason, @findings, @filename, @edge_id, @at)
ON CONFLICT (id) DO NOTHING;

-- name: ScanVerdictsOf :many
-- A version's verdicts, newest first.
SELECT * FROM policy.scan_verdicts WHERE purl = @purl ORDER BY at DESC, id DESC LIMIT 100;

-- name: LatestScans :many
-- Each scanner's latest verdict on each version.
SELECT DISTINCT ON (purl, scanner) purl, scanner, outcome, at FROM policy.scan_verdicts
WHERE purl = ANY(@purls::text[])
ORDER BY purl, scanner, at DESC, id DESC;

-- name: EndScanRequests :exec
-- Ends the requests of versions that no longer need them; keep names the
-- ones still needed as version_id, space, scanner.
DELETE FROM policy.scan_requests
WHERE version_id = ANY(@version_ids::bigint[]) AND NOT ((version_id::text || ' ' || scanner) = ANY(@keep::text[]));

-- name: PutScanRequest :exec
-- A request keeps the time it was first made.
INSERT INTO policy.scan_requests (version_id, purl, scanner, rule, filename, path, requested_at)
VALUES (@version_id, @purl, @scanner, @rule, @filename, @path, @requested_at)
ON CONFLICT (version_id, scanner) DO UPDATE SET rule = EXCLUDED.rule, filename = EXCLUDED.filename, path = EXCLUDED.path
    WHERE (policy.scan_requests.rule, policy.scan_requests.filename, policy.scan_requests.path)
          IS DISTINCT FROM (EXCLUDED.rule, EXCLUDED.filename, EXCLUDED.path);

-- name: ScanRequests :many
-- What the snapshot asks edges to scan: requests with a path, oldest first.
SELECT purl, scanner, filename, path, requested_at FROM policy.scan_requests
WHERE path <> ''
ORDER BY requested_at, purl, scanner
LIMIT @max_requests;

-- name: ScanRequestsOf :many
SELECT scanner, rule, requested_at FROM policy.scan_requests WHERE purl = @purl ORDER BY scanner;
