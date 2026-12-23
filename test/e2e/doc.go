// Package e2e holds the end-to-end scenarios that are each milestone's exit
// criteria (ARCH-TEST-1). The tests carry the `e2e` build tag and run
// against a stack started with `make up`; run them with `make e2e`.
//
// Package clients run in containers that share the edge's network
// namespace and reach it at https://localhost:$AIRLOCK_PORT. The tests read
// the edge's request log with `docker compose exec`, and the engine's cache
// counters from its development-only port.
//
// Environment:
//
//	E2E_UPSTREAM         fixtures (default) or public; must match the stack's mode
//	AIRLOCK_PORT         edge port (default 8443)
//	AIRLOCK_ENGINE_PORT  engine port, development only (default 8080)
//	ENGINE_IMAGE         set by make; docker compose needs it to parse the stack
package e2e
