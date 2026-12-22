# ADR-0004: Use PostgreSQL as the control plane's only stateful dependency

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §4.3, §9

## Context

The control plane needs relational data, a durable job queue and a usage ledger. Each additional datastore adds operational burden.

## Decision

PostgreSQL only, including the job queue (`FOR UPDATE SKIP LOCKED`) and partitioned ledger tables.

## Alternatives considered

- Kafka or NATS for events.
- ClickHouse for the ledger.

## Consequences

- One dependency to operate, back up and secure.
- Revisit if the hot raw-event tier (ADR-0014) exceeds about 250M rows, or if ingest cannot keep up at the NFR-3 peak.
