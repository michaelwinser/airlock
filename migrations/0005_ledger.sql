-- The usage ledger (DESIGN §9, §9.1): raw events and the compact tiers.
-- IDs of projects, builds, edges and versions refer to the identity and
-- catalog modules' rows but carry no foreign keys across modules
-- (ARCH-MOD-3).

-- +goose Up
CREATE SCHEMA ledger;

-- Every fetch an edge reported. Monthly partitions are created by the
-- ingest as events arrive. Delivery is at least once: (id, at) is unique,
-- and an edge resends an event with the same id and time.
CREATE TABLE ledger.usage_events (
    id          uuid        NOT NULL,
    at          timestamptz NOT NULL, -- when the edge served the request
    received_at timestamptz NOT NULL,
    edge_id     uuid        NOT NULL,
    identity    text        NOT NULL, -- as asserted; '' for anonymous
    project_id  uuid,
    build_id    uuid,
    ecosystem   text        NOT NULL,
    kind        text        NOT NULL CHECK (kind IN ('artifact', 'metadata', 'other')),
    purl        text        NOT NULL, -- versionless; '' when not classified
    version     text        NOT NULL,
    version_id  bigint,
    filename    text        NOT NULL,
    status      integer     NOT NULL,
    cache       text        NOT NULL CHECK (cache IN ('hit', 'miss', 'unknown')),
    bytes       bigint      NOT NULL,
    duration_ms bigint      NOT NULL,
    source_ip   inet,
    user_agent  text        NOT NULL,
    request_id  text        NOT NULL,
    PRIMARY KEY (id, at)
) PARTITION BY RANGE (at);

CREATE INDEX usage_events_project_at ON ledger.usage_events (project_id, at);
CREATE INDEX usage_events_version ON ledger.usage_events (version_id);

-- Artifacts served successfully, per project, version and day.
CREATE TABLE ledger.usage_daily (
    day        date   NOT NULL,
    project_id uuid   NOT NULL,
    version_id bigint NOT NULL,
    count      bigint NOT NULL,
    bytes      bigint NOT NULL,
    PRIMARY KEY (day, project_id, version_id)
);

-- One row per project and version it ever used: "who used X?"
CREATE TABLE ledger.usage_summary (
    project_id    uuid        NOT NULL,
    version_id    bigint      NOT NULL,
    first_seen    timestamptz NOT NULL,
    last_seen     timestamptz NOT NULL,
    build_count   bigint      NOT NULL, -- builds of the project that used it
    last_build_id uuid,
    PRIMARY KEY (project_id, version_id)
);

CREATE INDEX usage_summary_version ON ledger.usage_summary (version_id);

-- One row per build: the sorted IDs of the versions it fetched. DESIGN
-- §9.1's delta-encoded form can replace the array without changing
-- callers.
CREATE TABLE ledger.build_manifests (
    build_id    uuid        PRIMARY KEY,
    project_id  uuid        NOT NULL,
    version_ids bigint[]    NOT NULL,
    first_at    timestamptz NOT NULL,
    last_at     timestamptz NOT NULL
);

CREATE INDEX build_manifests_project ON ledger.build_manifests (project_id, last_at);

-- +goose Down
DROP SCHEMA ledger CASCADE;
