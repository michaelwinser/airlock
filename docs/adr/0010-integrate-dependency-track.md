# ADR-0010: Integrate with Dependency-Track rather than replicate it

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §2, §6.8

## Context

Portfolio vulnerability analytics is a mature, solved problem.

## Decision

Push SBOMs to Dependency-Track and ingest its findings. Native analysis is limited to OSV matching joined with the ledger.

## Alternatives considered

- Build full portfolio analytics natively.

## Consequences

- Less to build.
- Organizations need Dependency-Track for advanced analytics.
