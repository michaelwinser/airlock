# ADR-0013: License Airlock under MIT

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §11

## Context

The engine is GPL-3.0. The git-pkgs libraries Airlock uses are MIT.

## Decision

Airlock is MIT. It never imports or copies engine code (ARCH-ENG-2). Any patched engine build stays GPL-3.0 in `third_party/engine/`.

## Alternatives considered

- GPL-3.0 for Airlock.

## Consequences

- Dependencies must use permissive licences (CODE-DEP-3).
- A licence check runs in `make check`.
