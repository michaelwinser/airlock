package api

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// maxBody bounds every request body (ARCH-SEC-5, CODE-HTTP-2).
const maxBody = 1 << 20

// Database is what the status endpoint asks of the database.
type Database interface {
	SchemaVersion(ctx context.Context) (int64, error)
}

// Options are the API's dependencies.
type Options struct {
	Version    string // airlock-cp's build version
	AdminToken secret.String
	Database   Database
	Identity   identity.Service
	Log        *slog.Logger
}

// server implements gen.StrictServerInterface.
type server struct {
	version  string
	db       Database
	identity identity.Service
	log      *slog.Logger
}

var _ gen.StrictServerInterface = (*server)(nil)

// Handler returns the /v1 API, authenticated.
func Handler(opts Options) http.Handler {
	p := problems{log: opts.Log}
	s := &server{version: opts.Version, db: opts.Database, identity: opts.Identity, log: opts.Log}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		p.send(w, kindNotFound, "no such endpoint: "+r.Method+" "+r.URL.Path)
	})
	strict := gen.NewStrictHandlerWithOptions(s, nil, gen.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			p.write(w, r, &badRequest{err})
		},
		ResponseErrorHandlerFunc: p.write,
	})
	h := gen.HandlerWithOptions(strict, gen.StdHTTPServerOptions{
		BaseRouter:  mux,
		Middlewares: []gen.MiddlewareFunc{strictJSON},
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			p.write(w, r, &badRequest{err})
		},
	})
	return authenticate(opts.AdminToken, p, limitBody(h))
}

// authenticate admits requests carrying the admin token (ARCH-SEC-1).
func authenticate(admin secret.String, p problems, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || admin.Empty() || !admin.Equal(strings.TrimSpace(token)) {
			p.write(w, r, errUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(withActor(r.Context(), adminActor)))
	})
}

// limitBody caps request bodies, and marks every response uncacheable:
// some carry secrets, such as a newly issued token.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r)
	})
}

// GetStatus implements gen.StrictServerInterface. A database that does not
// answer is reported, not an error: status is how operators find out.
func (s *server) GetStatus(ctx context.Context, _ gen.GetStatusRequestObject) (gen.GetStatusResponseObject, error) {
	out := gen.GetStatus200JSONResponse{Version: s.version, Database: gen.DatabaseStatus{Ok: true}}
	v, err := s.db.SchemaVersion(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "status: database unavailable", obs.KeyErr, err)
		out.Database.Ok = false
	}
	out.Database.SchemaVersion = v
	return out, nil
}
