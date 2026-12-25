package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/connectors"
	"github.com/michaelwinser/airlock/internal/cp/sbom"

	"github.com/prometheus/client_golang/prometheus"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/reports"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/shared/clock"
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
	// Vuln reports the advisory feeds for the status endpoint; nil (vuln
	// disabled) omits them.
	Vuln VulnFeeds
	// Reports serves findings and advisories; nil (vuln disabled) makes
	// those endpoints say so.
	Reports vuln.Reports
	// Ingest stores reports from other tools; nil (vuln disabled) makes
	// the endpoint say so.
	Ingest vuln.Ingester
	// VEX records VEX statements; nil (vuln disabled) makes those
	// endpoints say so.
	VEX vuln.VEXService
	// Exports is the reports module: the report catalog, and exports
	// (which say so when there is no storage); nil makes both say so.
	Exports reports.Service
	// Archive is the ledger archive; nil without storage.
	Archive ledger.Archive
	// Scans records scanners' verdicts (scan.verdict events).
	Scans policy.Scans
	// DTrack is the Dependency-Track connector; nil when it is off.
	DTrack connectors.DTrack
	// DryRun evaluates a candidate policy; nil makes the endpoint say it
	// is unavailable.
	DryRun DryRunner
	// Catalog records the versions admission notices name; nil rejects
	// the notices.
	Catalog CatalogRecorder
	// SBOM assembles SBOMs; nil makes the SBOM endpoints say they are
	// unavailable.
	SBOM sbom.Service
	// Clock is the time for what the API records itself; nil is the real
	// clock.
	Clock clock.Clock
	// Accounts and Sessions sign people in (ADR-0020); nil turns sign-in
	// off. SessionTTL is how long a session lasts (0: 12h).
	Accounts   identity.Accounts
	Sessions   identity.Sessions
	SessionTTL time.Duration
}

// CatalogRecorder records versions in the catalog and reads them.
type CatalogRecorder interface {
	Record(ctx context.Context, seen []catalog.Seen) (map[catalog.VersionKey]int64, error)
	// VersionsOf returns a package's versions, or only version.
	VersionsOf(ctx context.Context, pkg, version string) ([]catalog.Version, error)
}

// DryRunner evaluates a candidate policy against the catalog.
type DryRunner interface {
	DryRun(ctx context.Context, candidate policy.Document) (policy.DryRun, error)
}

// VulnFeeds is what the status endpoint asks of the vuln module: every
// configured feed, synced or not, and how many advisories are stored.
type VulnFeeds interface {
	Feeds(ctx context.Context) ([]vuln.Feed, int64, error)
}

// JobCounter is what the status endpoint asks of the jobs queue.
type JobCounter interface {
	Counts(ctx context.Context) ([]jobs.Count, error)
}

// server implements gen.StrictServerInterface.
type server struct {
	version    string
	db         Database
	identity   identity.Service
	ledger     ledger.Service
	policy     policy.Service
	log        *slog.Logger
	events     *prometheus.CounterVec
	anomalies  *prometheus.CounterVec
	retention  gen.Retention
	jobs       JobCounter
	vuln       VulnFeeds
	reports    vuln.Reports
	ingest     vuln.Ingester
	vex        vuln.VEXService
	exports    reports.Service
	archive    ledger.Archive
	dtrack     connectors.DTrack
	scans      policy.Scans
	dryRun     DryRunner
	catalog    CatalogRecorder
	sbom       sbom.Service
	clock      clock.Clock
	people     people
	sessionTTL time.Duration
}

var _ gen.StrictServerInterface = (*server)(nil)

// Handler returns the /v1 API, authenticated.
func Handler(opts Options) http.Handler {
	p := problems{log: opts.Log}
	s := &server{version: opts.Version, db: opts.Database, identity: opts.Identity, ledger: opts.Ledger, policy: opts.Policy, log: opts.Log, retention: opts.Retention, jobs: opts.Jobs, vuln: opts.Vuln, reports: opts.Reports, ingest: opts.Ingest, vex: opts.VEX, exports: opts.Exports, archive: opts.Archive, dtrack: opts.DTrack, scans: opts.Scans, dryRun: opts.DryRun, catalog: opts.Catalog, sbom: opts.SBOM, clock: opts.Clock}
	if s.clock == nil {
		s.clock = clock.Real{}
	}
	s.people, s.sessionTTL = people{accounts: opts.Accounts, sessions: opts.Sessions}, opts.SessionTTL
	if s.sessionTTL <= 0 {
		s.sessionTTL = defaultSessionTTL
	}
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
	return authenticate(opts.AdminToken, opts.Identity, s.people, p, limitBody(h))
}

// limitBody caps request bodies, and marks every response uncacheable:
// some carry secrets, such as a newly issued token.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		limit := int64(maxBody)
		if r.URL.Path == ingestPath {
			limit = vuln.MaxReport
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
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
	out.Vuln = s.statusVuln(ctx)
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

func (s *server) statusVuln(ctx context.Context) *gen.VulnStatus {
	if s.vuln == nil {
		return nil
	}
	feeds, n, err := s.vuln.Feeds(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "status: vuln feeds unavailable", obs.KeyErr, err)
		return nil
	}
	out := &gen.VulnStatus{Advisories: n, Feeds: make([]gen.VulnFeed, 0, len(feeds))}
	for _, f := range feeds {
		out.Feeds = append(out.Feeds, gen.VulnFeed{
			Ecosystem: f.Ecosystem, SyncedAt: optionalTime(f.SyncedAt), Watermark: optionalTime(f.Watermark), LastError: optionalString(f.LastError),
		})
	}
	return out
}

// statusEdges caps the edges the status endpoint lists.
const statusEdges = 50

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
