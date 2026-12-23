package api

import "context"

// actorKey carries the authenticated principal (ARCH-SEC-1).
type actorKey struct{}

// adminActor is the admin token's principal in the audit log.
const adminActor = "admin"

func withActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// actor returns the authenticated principal. Every /v1 handler runs after
// authenticate, so it is always set.
func actor(ctx context.Context) string {
	a, _ := ctx.Value(actorKey{}).(string)
	return a
}
