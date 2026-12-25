-- The published views reports reads (ARCH-MOD-4), declared as sqlc sees
-- them: as tables. They are the owning modules' contracts (migrations
-- 0027-0029, 0033-0035); TestPublishedViews checks these declarations against the
-- views in the database, so the two cannot drift. Reports may name
-- nothing else of another module.

CREATE SCHEMA identity;
CREATE TABLE identity.pv_projects (
    id         uuid        NOT NULL,
    path       text        NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE TABLE identity.pv_builds (
    id         uuid        NOT NULL,
    project_id uuid        NOT NULL,
    name       text        NOT NULL,
    created_at timestamptz NOT NULL
);

CREATE SCHEMA ledger;
CREATE TABLE ledger.pv_usage_events (
    id          uuid        NOT NULL,
    at          timestamptz NOT NULL,
    edge_id     uuid        NOT NULL,
    identity    text        NOT NULL,
    project_id  uuid,
    build_id    uuid,
    ecosystem   text        NOT NULL,
    kind        text        NOT NULL,
    purl        text        NOT NULL,
    version     text        NOT NULL,
    version_id  bigint,
    filename    text        NOT NULL,
    status      integer     NOT NULL,
    cache       text        NOT NULL,
    bytes       bigint      NOT NULL,
    duration_ms bigint      NOT NULL,
    request_id  text        NOT NULL
);
CREATE TABLE ledger.pv_usage_summary (
    project_id    uuid        NOT NULL,
    version_id    bigint      NOT NULL,
    first_seen    timestamptz NOT NULL,
    last_seen     timestamptz NOT NULL,
    build_count   bigint      NOT NULL,
    last_build_id uuid
);

CREATE SCHEMA catalog;
CREATE TABLE catalog.pv_versions (
    id            bigint      NOT NULL,
    purl          text        NOT NULL,
    ecosystem     text        NOT NULL,
    version       text        NOT NULL,
    first_seen_at timestamptz NOT NULL,
    published_at  timestamptz,
    source        text        NOT NULL,
    license       text        NOT NULL
);

CREATE SCHEMA policy;
CREATE TABLE policy.pv_decisions (
    id           uuid        NOT NULL,
    version_id   bigint      NOT NULL,
    purl         text        NOT NULL,
    state        text        NOT NULL,
    shadow_state text        NOT NULL,
    rules        text[]      NOT NULL,
    created_at   timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL,
    state_since  timestamptz NOT NULL
);

CREATE SCHEMA vuln;
CREATE TABLE vuln.pv_findings (
    id              uuid        NOT NULL,
    group_id        uuid,
    advisory_id     text        NOT NULL,
    aliases         text[]      NOT NULL,
    severity        text        NOT NULL,
    cvss_score      real,
    summary         text        NOT NULL,
    version_id      bigint      NOT NULL,
    package_purl    text        NOT NULL,
    version         text        NOT NULL,
    source          text        NOT NULL,
    state           text        NOT NULL,
    first_seen_at   timestamptz NOT NULL,
    resolved_at     timestamptz,
    resolved_reason text
);
