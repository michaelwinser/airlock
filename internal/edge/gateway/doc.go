// Package gateway is the edge's front door (DESIGN §4.2): an HTTP reverse
// proxy in front of the engine that requires every request to name its
// project (DESIGN §5, asserted identity) and records who fetched what.
//
// For each request the gateway:
//   - assigns a request ID, returned to the client as X-Airlock-Request;
//   - accepts only allowlisted ecosystem paths (/npm/, /pypi/, /go/,
//     /cargo/, /gem/) and GET or HEAD, so the engine's admin surfaces
//     (/ui, /api, /_internal, /metrics) are unreachable (ARCH-SEC-3);
//   - reads the identity from the client's native credential field
//     (credential.go) and refuses requests without one, unless
//     AllowAnonymous is set;
//   - strips the client's credentials and any client-sent X-Airlock-*
//     headers, adds X-Airlock-Request and X-Airlock-Principal, and streams
//     the engine's response back (CODE-HTTP-4);
//   - adds `auth-required: true` to Cargo's config.json, without which
//     Cargo sends no credentials (cargo.go);
//   - writes one Record per request to the request log.
//
// Every refusal is written by one function, refuse, from one table of
// reasons (CODE-ERR-4), and tells the client why and what to do next
// (ARCH-API-9).
//
// Outbound dependency: the engine, through Options.Transport, whose
// timeouts the caller sets (ARCH-FAIL-1). If the engine cannot be reached
// or answers malformed metadata, the request fails closed with a 502
// explaining that the package service is unavailable.
package gateway
