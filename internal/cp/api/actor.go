package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// principal is who a request authenticated as (ARCH-SEC-1).
type principal struct {
	kind string // kindAdmin or kindEdge
	id   string // the edge's ID; empty for the admin
	name string // the edge's name; empty for the admin
}

const (
	principalAdmin = "admin"
	principalEdge  = "edge"
)

type principalKey struct{}

// actor names the principal in the audit log.
func actor(ctx context.Context) string {
	p, _ := ctx.Value(principalKey{}).(principal)
	if p.kind == principalEdge {
		return "edge:" + p.name
	}
	return p.kind
}

func principalOf(ctx context.Context) principal {
	p, _ := ctx.Value(principalKey{}).(principal)
	return p
}

// edgeRoutes are the operations edges call, and the only ones they may
// call. Every other operation takes the admin token.
var edgeRoutes = map[string]bool{
	"POST /v1/dataplane/events":                 true,
	"GET /v1/dataplane/snapshot":                true,
	"GET /v1/dataplane/snapshot/parts/{digest}": true,
}

var errForbidden = errors.New("this token cannot call this endpoint")

// authenticate admits requests carrying the admin token or an edge token.
func authenticate(admin secret.String, ids identity.Service, p problems, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		token = strings.TrimSpace(token)
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
			p.write(w, r, errUnauthorized)
			return
		}
		var who principal
		switch {
		case !admin.Empty() && admin.Equal(token):
			who = principal{kind: principalAdmin}
		case strings.HasPrefix(token, identity.EdgeTokenPrefix):
			e, err := ids.AuthenticateEdge(r.Context(), token)
			if errors.Is(err, identity.ErrUnauthenticated) {
				err = errUnauthorized
			}
			if err != nil {
				p.write(w, r, err)
				return
			}
			who = principal{kind: principalEdge, id: e.ID, name: e.Name}
		default:
			p.write(w, r, errUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, who)))
	})
}

// authorize is a per-route middleware: it runs after routing, so
// r.Pattern names the operation ("POST /v1/projects").
func authorize(p problems) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			want := principalAdmin
			if edgeRoutes[r.Pattern] {
				want = principalEdge
			}
			if principalOf(r.Context()).kind != want {
				p.write(w, r, errForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
