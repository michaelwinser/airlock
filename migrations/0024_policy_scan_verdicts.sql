-- Scanner verdicts (DESIGN §7.6, M7): what each artifact scanner said of a
-- version's artifact when admission had it scanned, shipped by edges as
-- scan.verdict events. Evidence for airlockctl why, and what the scan
-- requirement reads. Keyed by the event's ID, so a redelivered event is
-- recorded once. purl is versioned, as policy.decisions spells it.

-- +goose Up
CREATE TABLE policy.scan_verdicts (
    id         uuid        PRIMARY KEY,
    purl       text        NOT NULL,
    scanner    text        NOT NULL,
    outcome    text        NOT NULL CHECK (outcome IN ('pass', 'fail', 'error')),
    reason     text        NOT NULL DEFAULT '',
    findings   jsonb       NOT NULL DEFAULT '[]',
    filename   text        NOT NULL DEFAULT '',
    edge_id    uuid        NOT NULL,
    at         timestamptz NOT NULL
);
CREATE INDEX scan_verdicts_purl ON policy.scan_verdicts (purl, at DESC);

-- +goose Down
DROP TABLE policy.scan_verdicts;
