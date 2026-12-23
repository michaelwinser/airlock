# The control-plane API

`airlock-cp` serves its API under `/v1` (DESIGN §8.1). The contract is
[`api/openapi.yaml`](../api/openapi.yaml), OpenAPI 3.1; the Go types, the
server interface and the client `airlockctl` uses are generated from it
(`make generate`, ARCH-API-1). Within `/v1`, changes are additive only
(ARCH-API-3).

## Authentication

Every `/v1` request needs `Authorization: Bearer <token>`. In M2 the only
token is the admin token (`auth.admin_token`, docs/configuration.md); roles
and per-user tokens come later (DESIGN §10).

## Errors

Every error is an RFC 9457 problem (`application/problem+json`) with a
`type`, a `title`, the `status` and, usually, a `detail` saying what went
wrong in this case. `type` is stable per kind and links to the kind's
section below (ARCH-API-7). A kind never changes meaning (ARCH-API-6); new
kinds may be added, so clients should treat an unknown `type` by its
`status`.

### unauthorized

401. The request has no `Authorization: Bearer` header, or its token is not
valid. The response carries `WWW-Authenticate: Bearer`.

### not-found

404. No such endpoint, or no such object.

### bad-request

400. The request does not match the API: a malformed parameter or body. The
detail names the problem.

### unavailable

503. The control plane could not complete the request in time, usually
because its database is unreachable. Retry with backoff.

### internal

500. An unexpected error. The control plane logged it; the response does
not repeat it.
