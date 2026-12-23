# ADR-0007: Define usage as observed plus declared, reconciled

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §6.7

## Context

Client-side caches hide fetches from the proxy, so observed traffic alone under-reports what a build used.

## Decision

The ledger records observed fetches. Builds may submit declared SBOMs or lockfiles. Build SBOMs merge both sets and report the differences.

## Alternatives considered

- Observed usage only.
- Declared usage only.

## Consequences

- Clean-cache CI gives near-complete observed data.
- Reconciliation exposes caching and bypass.
