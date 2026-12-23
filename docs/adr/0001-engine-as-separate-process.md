# ADR-0001: Run the engine as a separate, pinned, unmodified process

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §4.1, §11

## Context

Airlock needs registry protocol support, caching, integrity checks, cooldown, a denylist and a scan gate for many ecosystems. The git-pkgs proxy already provides these. Its Go packages live under `internal/` and cannot be imported, it is GPL-3.0, and it changes almost daily.

## Decision

Airlock runs a released engine image, pinned by digest, as its own process. It drives the engine only through HTTP, its configuration file, reload, the scanner contract and the access log (ARCH-ENG-1). Gaps are closed upstream first (DESIGN §11).

## Alternatives considered

- Fork the engine and embed Airlock features in it.
- Rewrite the registry protocols in Airlock.

## Consequences

- Engine upgrades are a pin bump plus the contract test suite.
- Some features need workarounds until upstream changes land (U1–U6).
- Licences stay separate (see ADR-0013).
