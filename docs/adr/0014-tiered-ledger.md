# ADR-0014: Store the ledger in tiers with retention as configuration

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §9.1

## Context

Clean-cache CI makes raw events scale with builds × dependencies: about 200M–900M a year (DESIGN §9.1). Most questions need only which project or build used which version, and when.

## Decision

Use a hot raw-event window (default 90 days), a Parquet archive in object storage (default forever), and compact build manifests and a usage summary (default forever). Each tier's retention is a setting, and by default nothing is deleted.

## Alternatives considered

- Keep all raw events in Postgres.
- A fixed retention limit.
- ClickHouse.

## Consequences

- "Who used X?" stays fast over all history.
- Forensic queries on archived months need a rehydrate step or an external engine such as DuckDB.
