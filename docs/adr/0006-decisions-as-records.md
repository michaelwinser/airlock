# ADR-0006: Make policy decisions first-class records

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §7.3

## Context

Asynchronous policy, approvals, waivers, audit and "why was this blocked?" all need a durable answer per package version.

## Decision

Each version has a decision record with state, reasons, evidence and validity. Every transition is appended to `decision_events`. Enforcement consumes decisions and does not re-derive them.

## Alternatives considered

- Stateless rule evaluation at request time.

## Consequences

- Only the policy module writes decisions (ARCH-POL-2).
- Refusals are always explainable (ARCH-POL-4).
