package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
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
	Ledger     ledger.Service
	Policy     policy.Service
	Log        *slog.Logger
	// Metrics registers the API's metrics; nil registers none.
	Metrics prometheus.Registerer
	// Retention is reported by the status endpoint.
	Retention gen.Retention
	// Jobs counts background jobs for the status endpoint; nil omits them.
	Jobs JobCounter
}

// JobCounter is what the status endpoint asks of the jobs queue.
type JobCounter interface {
	Counts(ctx context.Context) ([]jobs.Count, error)
}

// server implements gen.StrictServerInterface.
type server struct {
	version   string
	db        Database
	identity  identity.Service
	ledger    ledger.Service
	policy    policy.Service
	log       *slog.Logger
	events    *prometheus.CounterVec
	anomalies *prometheus.CounterVec
	retention gen.Retention
	jobs      JobCounter
}

var _ gen.StrictServerInterface = (*server)(nil)

// Handler returns the /v1 API, authenticated.
func Handler(opts Options) http.Handler {
	p := problems{log: opts.Log}
	s := &server{version: opts.Version, db: opts.Database, identity: opts.Identity, ledger: opts.Ledger, policy: opts.Policy, log: opts.Log, retention: opts.Retention, jobs: opts.Jobs}
	s.events = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "airlock_cp_events_total",
		Help: "Usage events received from edges, by what became of them: accepted, duplicate or rejected.",
	}, []string{"result"})
	s.anomalies = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "airlock_cp_anomalies_total",
		Help: "Anomalies flagged in usage, by kind (new_network).",
	}, []string{"kind"})
	if opts.Metrics != nil {
		opts.Metrics.MustRegister(s.events, s.anomalies)
	}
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
		BaseRouter: mux,
		// Applied last to first: authorize, then strictJSON.
		Middlewares: []gen.MiddlewareFunc{strictJSON, authorize(p)},
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			p.write(w, r, &badRequest{err})
		},
	})
	return authenticate(opts.AdminToken, opts.Identity, p, limitBody(h))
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
	out.Ledger = &gen.LedgerStatus{Retention: s.retention}
	if !out.Database.Ok {
		return out, nil
	}
	out.Jobs = s.statusJobs(ctx)
	edges, err := s.identity.Edges(ctx, "", statusEdges)
	if err != nil {
		s.log.WarnContext(ctx, "status: edges unavailable", obs.KeyErr, err)
		return out, nil
	}
	list := make([]gen.EdgeStatus, 0, len(edges))
	for _, e := range edges {
		list = append(list, gen.EdgeStatus{Name: e.Name, LastSeenAt: e.LastUsedAt})
	}
	out.Edges = &list
	return out, nil
}

func (s *server) statusJobs(ctx context.Context) *[]gen.JobStatus {
	if s.jobs == nil {
		return nil
	}
	counts, err := s.jobs.Counts(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "status: jobs unavailable", obs.KeyErr, err)
		return nil
	}
	list := make([]gen.JobStatus, 0, len(counts))
	for _, c := range counts {
		list = append(list, gen.JobStatus{Kind: c.Kind, Queued: c.Queued, Dead: c.Dead})
	}
	return &list
}

// statusEdges caps the edges the status endpoint lists.
const statusEdges = 50
