# ADR-0012: Keep policy org-wide until identity is verified

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §5.1

## Context

With asserted identity, a project could claim to be another project.

## Decision

Policy is org-wide until verified identity ships (M10). Per-project policy follows in M11.

## Alternatives considered

- Per-project policy from the start.

## Consequences

- Spoofing can misattribute usage but cannot unlock packages.
