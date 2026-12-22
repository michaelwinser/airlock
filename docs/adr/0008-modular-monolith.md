# ADR-0008: Build the control plane as a modular monolith

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §4.3

## Context

The control plane has about ten domains. Running them as separate services would multiply deployment and consistency work.

## Decision

One `airlock-cp` binary. Each module has a root package with a `Service` interface and owns its own Postgres schema. Cross-module access goes through interfaces, jobs or published views (ARCH-MOD-*).

## Alternatives considered

- Microservices.

## Consequences

- Simple to operate.
- Module boundaries keep changes local and allow a later split.
