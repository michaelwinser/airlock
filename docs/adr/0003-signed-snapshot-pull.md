# ADR-0003: Distribute policy to the data plane as signed, pulled snapshots

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §4.2, §8.2

## Context

The data plane must keep serving when the control plane is down (NFR-2), and must not call it on the request path (ARCH-PLANE-1).

## Decision

The control plane compiles a versioned, ed25519-signed snapshot. Edges pull it with `If-None-Match`, verify it, keep the last good copy on disk, and render engine configuration from it.

## Alternatives considered

- Pushing snapshots to edges.
- Edges querying the control plane per request.

## Consequences

- Policy changes take effect within the poll interval (target 60 s).
- Snapshot size must be managed. Delta snapshots come later (M12).
