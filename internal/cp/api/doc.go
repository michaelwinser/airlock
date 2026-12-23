// Package api is the control plane's HTTP API (DESIGN §8.1): it implements
// the strict server interface generated from api/openapi.yaml, and does
// authentication, authorization and auditing (ARCH-MOD-6). Business rules
// live in the modules it calls, never in handlers.
//
// Every error a client sees is an RFC 9457 problem, chosen in one place,
// problem.go (ARCH-API-7, CODE-ERR-4). The kinds are documented in
// docs/api.md.
//
// Authentication (ARCH-SEC-1): every /v1 request needs
// "Authorization: Bearer <token>". In M2 the only token is the admin
// token, compared in constant time (CODE-SEC-2).
package api
