-- Networks each project has been seen from, and anomalies flagged when a
-- project appears from a new one (ROADMAP M2, PRD FR-2.2). A network is
-- the source IP's /24 (IPv4) or /64 (IPv6).

-- +goose Up
CREATE TABLE ledger.project_networks (
    project_id uuid        NOT NULL,
    network    cidr        NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    PRIMARY KEY (project_id, network)
);

-- One row per new network after a project's first. The ID is the first
-- event's, which is from that network.
CREATE TABLE ledger.anomalies (
    id          uuid        PRIMARY KEY,
    kind        text        NOT NULL CHECK (kind IN ('new_network')),
    project_id  uuid        NOT NULL,
    network     cidr        NOT NULL,
    identity    text        NOT NULL,
    source_ip   inet        NOT NULL,
    at          timestamptz NOT NULL, -- when the edge served the event
    detected_at timestamptz NOT NULL,
    UNIQUE (project_id, network)
);
CREATE INDEX anomalies_recent ON ledger.anomalies (detected_at DESC, id DESC);
CREATE INDEX anomalies_project ON ledger.anomalies (project_id, detected_at DESC, id DESC);

-- +goose Down
DROP TABLE ledger.anomalies;
DROP TABLE ledger.project_networks;
