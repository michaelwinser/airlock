// Package e2e holds the end-to-end scenarios that are each milestone's exit
// criteria (ARCH-TEST-1). The tests carry the `e2e` build tag and run
// against a stack started with `make up`; run them with `make e2e`.
//
// Environment:
//
//	E2E_UPSTREAM    fixtures (default) or public; must match the stack's mode
//	E2E_ENGINE_URL  engine URL reachable from the host (default http://127.0.0.1:$AIRLOCK_ENGINE_PORT, port 8080)
//	ENGINE_IMAGE    set by make; docker compose needs it to parse the stack
package e2e
