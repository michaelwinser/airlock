# ADR-0002: Put an edge sidecar in front of the engine

- **Status:** Accepted
- **Date:** 2026-12-21
- **Design reference:** DESIGN.md §4.2

## Context

Identity, attribution, offline token checks, admission decisions and durable event shipping must happen next to the engine. They cannot depend on the control plane being reachable.

## Decision

`airlock-edge` runs beside each engine. It holds the gateway, admission endpoint, snapshot sync and event shipper.

## Alternatives considered

- Authentication in an ingress (nginx, Envoy), with everything else in the control plane.

## Consequences

- An extra hop on every request, so latency budgets apply (NFR-1).
- Ingress authentication alone could not produce attributed usage events; the edge can.
