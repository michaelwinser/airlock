# ADR-0016: Build metadata and declared lockfiles go through the edge

- **Status:** Accepted (owner, 2026-12-24)
- **Date:** 2026-12-24
- **Design reference:** DESIGN.md §6.7, §8.2; FR-2.6, FR-3.5; ARCH-PLANE-1, ARCH-SEC-3, ARCH-SEC-5, ARCH-API-4

## Context

M5 lets a CI job describe its build (commit, branch, pipeline URL, start and end) and upload what it declares it uses (a lockfile or an SBOM), so the control plane can reconcile declared against observed usage (`airlockctl ci begin|end`).

CI jobs talk only to the edge. They hold no control-plane credential, and identity is asserted (`project~build`, DESIGN §5.1). CI egress is often restricted to the edge (PRD §12).

## Decision

1. The edge's client listener serves Airlock's own build endpoints, `PUT /airlock/v1/build` (metadata) and `PUT /airlock/v1/build/declared?file=<name>` (a lockfile or SBOM, at most 10 MiB). They take the same asserted identity as package requests and must name a build. The edge answers them itself; they are never forwarded to the engine.
2. The edge parses declared files (`git-pkgs/manifests`, `git-pkgs/sbom`) and ships the result as events on the existing channel: `build.metadata`, and `build.declared` with the components in parts of at most 500 (file name, file SHA-256, part i of n). A file with more than 50,000 components is refused.
3. Delivery is asynchronous, through the spool, as usage is. `airlockctl ci end` does not wait for reconciliation; `airlockctl build show` has it seconds later.
4. The shipper caps each batch by size as well as count, below the control plane's 1 MiB body limit.

## Alternatives considered

- **CI calls the control plane directly with a shared CI token.** Results are synchronous, but every CI system needs the token and a route to the control plane, and with asserted identity the token proves nothing about which build is calling. Rejected by the owner.
- **The edge forwards the raw file to the control plane, which parses it.** It keeps parsing in one place, but needs a blob path beside the event channel (a file spool and an upload endpoint). Parsing at the edge keeps the channel one kind of message, small and idempotent, and the file never needs storing.

## Consequences

- ARCH-SEC-3 gains a sentence: the client listener also answers `/airlock/v1/*` itself. The allowlist toward the engine is unchanged.
- The event schema is unchanged but for new optional fields: build events fill the fields every event requires with neutral values (kind `other`, status 200, cache `unknown`, duration 0; bytes is the file's size). Older control planes reject the new types per event (ARCH-API-4), so a newer edge loses build uploads, not usage, until the control plane is upgraded.
- Parsers of declared files are external input in the data plane: they get fuzz tests (ARCH-SEC-5), and run off the package request path (ARCH-PLANE-1 is unaffected: no control-plane call is made).
- The raw file is not kept; its SHA-256 is, so an upload can be matched to a file a team holds.
