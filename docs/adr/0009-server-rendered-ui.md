# ADR-0009: Build the web UI with server-rendered templates and htmx

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §4.5

## Context

All code is Go, and implementation is agent-driven. A JavaScript toolchain adds a second ecosystem to maintain.

## Decision

Use `html/template` with htmx, embedded in `airlock-cp`.

## Alternatives considered

- A React or other single-page app.

## Consequences

- Fewer interactive niceties.
- No JS build chain.
