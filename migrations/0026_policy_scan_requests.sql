-- Rescans the scan requirement asks for (DESIGN §7.6, M7): a version a
-- scan rule matches with no verdict from its scanner, an error, or a pass
-- older than the rule's valid_for. Deciding the version keeps them; the
-- snapshot carries those with an artifact path (scans.requested), and an
-- edge holding the artifact has it scanned and ships the verdict, which
-- decides the version again and ends the request.

-- +goose Up
CREATE TABLE policy.scan_requests (
    version_id   bigint      NOT NULL,
    purl         text        NOT NULL, -- versioned
    scanner      text        NOT NULL,
    rule         text        NOT NULL,
    filename     text        NOT NULL DEFAULT '',
    path         text        NOT NULL DEFAULT '', -- empty while no edge has served the artifact whole
    requested_at timestamptz NOT NULL,
    PRIMARY KEY (version_id, scanner)
);
CREATE INDEX scan_requests_purl ON policy.scan_requests (purl);

-- +goose Down
DROP TABLE policy.scan_requests;
