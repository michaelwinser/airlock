package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// principal is who a request authenticated as (ARCH-SEC-1).
type principal struct {
	kind    string // principalAdmin, principalEdge or principalUser
	id      string // the edge's ID; empty for the others
	name    string // the edge's or person's name; empty for the admin
	user    identity.User
	session identity.Session
}

const (
	principalAdmin = "admin"
	principalEdge  = "edge"
	principalUser  = "user"
)

type principalKey struct{}

// actor names the principal in the audit log.
func actor(ctx context.Context) string {
	p, _ := ctx.Value(principalKey{}).(principal)
	switch p.kind {
	case principalEdge:
		return "edge:" + p.name
	case principalUser:
		return "user:" + p.name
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

// signIn is the one operation that takes no token.
const signIn = "POST /v1/sessions"

// selfRoutes are what any signed-in person may call about themselves.
var selfRoutes = map[string]bool{"GET /v1/me": true, "DELETE /v1/sessions/current": true}

// people resolves session tokens to people; nil when sign-in is off.
type people struct {
	accounts identity.Accounts
	sessions identity.Sessions
}

func (pp people) principal(r *http.Request, token string) (principal, error) {
	if pp.accounts == nil || pp.sessions == nil {
		return principal{}, errUnauthorized
	}
	sess, err := pp.sessions.SessionByToken(r.Context(), token)
	if errors.Is(err, identity.ErrUnauthenticated) {
		return principal{}, errSessionEnded
	}
	if err != nil {
		return principal{}, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	u, err := pp.accounts.User(sess.User)
	if errors.Is(err, identity.ErrNotFound) {
		return principal{}, errSessionEnded // Removed from the users file.
	}
	if err != nil {
		return principal{}, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return principal{kind: principalUser, name: u.Name, user: u, session: sess}, nil
}

var errSessionEnded = fmt.Errorf("%w: the session has ended or expired; sign in again", errUnauthorized)

// authenticate admits requests carrying the admin token, an edge token
// or a session token, and sign-in requests, which carry none.
func authenticate(admin secret.String, ids identity.Service, pp people, p problems, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method+" "+r.URL.Path == signIn {
			next.ServeHTTP(w, r)
			return
		}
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
		case strings.HasPrefix(token, identity.SessionTokenPrefix):
			var err error
			if who, err = pp.principal(r, token); err != nil {
				p.write(w, r, err)
				return
			}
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
			if err := allowed(principalOf(r.Context()), r); err != nil {
				p.write(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// allowed reports whether who may call the operation r routed to. Until
// each operation names its role, a person may read (with any role) and
// call selfRoutes; everything else stays the admin token's.
func allowed(who principal, r *http.Request) error {
	switch {
	case r.Pattern == signIn:
		return nil
	case edgeRoutes[r.Pattern]:
		if who.kind == principalEdge {
			return nil
		}
	case who.kind == principalEdge:
		if r.Pattern == "GET /v1/me" {
			return nil
		}
	case who.kind == principalAdmin:
		return nil
	case who.kind == principalUser:
		if selfRoutes[r.Pattern] || (r.Method == http.MethodGet && who.user.Can(identity.RoleViewer)) {
			return nil
		}
		return fmt.Errorf("%w: %s cannot %s with roles %s", errForbidden, who.name, r.Pattern, roleList(who.user.Roles))
	}
	return errForbidden
}

func roleList(roles []identity.Role) string {
	if len(roles) == 0 {
		return "none"
	}
	s := make([]string, len(roles))
	for i, r := range roles {
		s[i] = string(r)
	}
	return strings.Join(s, ", ")
}
