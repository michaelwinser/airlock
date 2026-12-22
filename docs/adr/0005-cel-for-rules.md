# ADR-0005: Write policy rules in CEL

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §7.2

## Context

Rules must be evaluated safely and quickly in the data plane, type-checked against a fact schema, and readable by people and agents.

## Decision

Rules are CEL expressions (`google/cel-go`), compiled and type-checked in the control plane and evaluated in both planes.

## Alternatives considered

- OPA/Rego.
- A custom DSL.
- Go plugins.

## Consequences

- Policies are mostly boolean predicates. More complex logic becomes an evaluator kind.
- OPA can be added later as an evaluator if needed.
