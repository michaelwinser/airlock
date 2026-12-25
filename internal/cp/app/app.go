// Package app runs airlock-cp: it connects to PostgreSQL, applies the
// migrations, and serves the API with /healthz, /readyz and /metrics
// (ARCH-OBS-1). cmd/airlock-cp only parses flags and calls Run.
//
// It also runs the background jobs (internal/cp/jobs).
//
// Outbound dependency: PostgreSQL (internal/cp/postgres documents its
// timeouts). Failure: Run fails if the database cannot be reached or
// migrated at startup; later, /readyz reports 503 while the database is
// unreachable, with a 3 s check.
package app

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/git-pkgs/registries"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/blobstore"
	"github.com/michaelwinser/airlock/internal/cp/catalog"
	catalogstore "github.com/michaelwinser/airlock/internal/cp/catalog/store"
	"github.com/michaelwinser/airlock/internal/cp/catalog/upstream"
	"github.com/michaelwinser/airlock/internal/cp/connectors"
	"github.com/michaelwinser/airlock/internal/cp/cpconfig"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/accounts"
	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/archive"
	ledgerstore "github.com/michaelwinser/airlock/internal/cp/ledger/store"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/decide"
	"github.com/michaelwinser/airlock/internal/cp/policy/index"
	policystore "github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/cp/reports"
	reportsstore "github.com/michaelwinser/airlock/internal/cp/reports/store"
	sbomexport "github.com/michaelwinser/airlock/internal/cp/sbom/export"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/ingest"
	"github.com/michaelwinser/airlock/internal/cp/vuln/match"
	"github.com/michaelwinser/airlock/internal/cp/vuln/osv"
	vulnstore "github.com/michaelwinser/airlock/internal/cp/vuln/store"
	"github.com/michaelwinser/airlock/internal/cp/web"
	"github.com/michaelwinser/airlock/internal/shared/buildinfo"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/config"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
	"github.com/michaelwinser/airlock/migrations"
)

// shutdownGrace is how long in-flight requests get to finish on shutdown.
const shutdownGrace = 10 * time.Second

// Options are Run's dependencies.
type Options struct {
	Config cpconfig.Config
	Log    *slog.Logger
	Clock  clock.Clock
	// Ready, if set, is called with the bound address once the listener
	// accepts connections (for tests and ":0" ports).
	Ready func(net.Addr)
}

// Run serves until ctx is done, then shuts down gracefully.
func Run(ctx context.Context, opts Options) error {
	cfg := opts.Config
	signingKey, err := snapshot.LoadPrivateKey(cfg.Snapshot.SigningKeyFile)
	if err != nil {
		return fmt.Errorf("snapshot.signing_key_file: %w", err)
	}
	pool, err := postgres.Open(ctx, cfg.Database.URL, int32(cfg.Database.MaxConns)) //nolint:gosec // G115: Validate caps max_conns at 1000.
	if err != nil {
		return err //nolint:wrapcheck // Already says what failed.
	}
	defer pool.Close()
	version, err := postgres.Migrate(ctx, pool, migrations.FS, opts.Log)
	if err != nil {
		return err //nolint:wrapcheck // Already says what failed.
	}

	store, closeStore, err := openStorage(ctx, cfg.Storage, signingKey, opts)
	if err != nil {
		return err
	}
	defer closeStore()

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	ids := id.NewULID(opts.Clock)
	idents := identitystore.New(pool, opts.Clock, ids)
	queue := jobs.NewQueue(opts.Clock, ids)
	hooks := webhooks(cfg.Webhooks, queue, opts.Clock)
	var notifier connectors.Notifier
	kinds := []jobs.Kind{}
	if hooks != nil {
		notifier = hooks
		kinds = append(kinds, hooks.Kind())
	}
	vulns, err := vulnModule(cfg.Vuln, pool, queue, ids, notifier, opts)
	if err != nil {
		return err
	}
	if err := vulns.regroup(ctx, pool); err != nil {
		return err
	}
	// Deciding needs the catalog, whose new versions are decided: the hook
	// refers to decider, set below, and runs only once jobs run.
	var decider *decide.Decider
	catalog := catalogstore.New(pool, func(ctx context.Context, tx pgx.Tx, vs []int64) error {
		if err := vulns.onNewVersions(ctx, tx, vs); err != nil {
			return err
		}
		return decider.Versions(ctx, tx, vs, decide.CauseNewVersion)
	})
	catalog.OnPublished(func(ctx context.Context, tx pgx.Tx, vs []int64) error {
		return decider.Versions(ctx, tx, vs, decide.CauseRelease)
	})
	releases, err := releasesModule(cfg.Upstream, catalog, opts)
	if err != nil {
		return err
	}
	kinds = append(kinds, releases...)
	policies := policystore.New(pool, opts.Clock, idents, ids, signingKey)
	decider = decide.New(decide.Options{
		Store: policies, Catalog: catalog, Advisories: vulns.advisories(), Queue: queue, DB: pool, Clock: opts.Clock, Log: opts.Log,
	})
	policies.OnChange(func(ctx context.Context, tx pgx.Tx) error { return decider.All(ctx, tx, decide.CausePolicy) })
	policies.OnRedecide(decider.Versions)
	policies.OnWaiverDue(decider.SweepWaiversAt)
	if notifier != nil {
		policies.OnApprovalChange(approvalEvents(notifier, opts.Clock, ids))
		policies.OnWaiverChange(waiverEvents(notifier, opts.Clock, ids))
		policies.OnDecisionChange(decisionEvents(notifier, ids))
		policies.OnScanVerdict(scanEvents(notifier, ids))
	}
	vulns.decideOnMatch(decider)
	if err := vulns.indexAdvisories(ctx, pool, policies, opts.Log); err != nil {
		return err
	}
	vulns.matchCatalog(catalog)
	// Decide everything once at start, so versions recorded before
	// decisions existed (or while a job was lost) get one.
	if err := decider.All(ctx, pool, decide.CauseStartup); err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	ledgers := ledgerstore.New(pool, opts.Clock, idents, catalog)
	ledgers.SetHot(cfg.Ledger.Hot.D())
	archives, archiveJobs := archiveModule(pool, store, queue, ids, cfg.Ledger, opts)
	kinds = append(kinds, archiveJobs...)
	sboms := sbomexport.New(sbomexport.Options{
		Ledger: ledgers, Decisions: policies, Clock: opts.Clock, IDs: ids, Tool: "airlock-" + buildinfo.Get().Version,
	})
	dt := dependencyTrack(cfg.DTrack, pool, queue, idents, sboms, vulns.ingester(), opts)
	if dt != nil {
		kinds = append(kinds, dt.Kinds()...)
	}
	exports, exportKinds := exportsModule(pool, queue, ids, store, cfg.Storage, opts)
	kinds = append(kinds, exportKinds...)
	runner, err := jobs.NewRunner(jobs.RunnerOptions{
		Pool: pool, Clock: opts.Clock, Queue: queue, Log: opts.Log,
		Workers: cfg.Jobs.Workers, Poll: cfg.Jobs.PollInterval.D(), Metrics: reg,
	}, append(append(kinds, decider.Kinds()...), vulns.kinds()...)...)
	if err != nil {
		return fmt.Errorf("jobs: %w", err)
	}
	accts, err := peopleAccounts(cfg.Auth, opts.Log)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	apiHandler := api.Handler(api.Options{
		Version: buildinfo.Get().Version, AdminToken: cfg.Auth.AdminToken,
		Database: database{pool}, Identity: idents, Ledger: ledgers,
		Policy: policies, DryRun: dryRunner{decider, ledgers}, Catalog: catalog, Log: opts.Log,
		SBOM: sboms, DTrack: dtrackOption(dt), Scans: policies,
		Metrics: reg, Retention: retention(cfg.Ledger), Jobs: jobCounter{pool}, Vuln: vulns.feeds(), Reports: vulns.reports(), Ingest: vulns.ingester(), VEX: vulns.vexService(), Exports: exports, Archive: archives,
		Clock: opts.Clock, Accounts: accts, Sessions: idents, SessionTTL: cfg.Auth.SessionTTL.D(),
	})
	if err := mountPeople(mux, apiHandler, pool, opts); err != nil {
		return err
	}
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mountDownloads(mux, store, opts.Log)

	l, err := listen(ctx, cfg.Listen, cfg.TLS)
	if err != nil {
		return err
	}
	if opts.Ready != nil {
		opts.Ready(l.Addr())
	}
	opts.Log.InfoContext(ctx, "control plane serving", "listen", l.Addr().String(), "tls", !cfg.TLS.Disabled, "schema_version", version)
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return runner.Run(gctx) })
	g.Go(func() error { return serve(gctx, l, newServer(recoverer(opts.Log, mux), opts.Log)) })
	return g.Wait() //nolint:wrapcheck // Each returns a wrapped error.
}

// vulnParts is the vuln module as wired: nil when vuln is disabled.
type vulnParts struct {
	status  vulnFeeds
	syncer  *ingest.Syncer
	matcher *match.Matcher
	match   match.Options
	queue   *jobs.Queue
	every   time.Duration
	indexer *index.Indexer // the snapshot's advisory index, set by indexAdvisories
}

// vulnModule builds the vuln module, or nil when it is disabled. Matching
// needs the catalog, which needs vulnModule's hook, so matchCatalog
// completes it.
func vulnModule(cfg cpconfig.Vuln, pool *pgxpool.Pool, queue *jobs.Queue, ids id.Generator, n connectors.Notifier, opts Options) (*vulnParts, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	src, err := osv.New(cfg.OSVURL, &http.Client{Timeout: osvTimeout})
	if err != nil {
		return nil, fmt.Errorf("vuln: %w", err)
	}
	st := vulnstore.New(pool, opts.Clock)
	v := &vulnParts{
		status: vulnFeeds{st, cfg.Ecosystems}, queue: queue, every: cfg.SyncInterval.D(),
		match: match.Options{Store: st, IDs: ids, Clock: opts.Clock, Log: opts.Log, Changed: findingEvents(n, opts.Clock, ids)},
	}
	v.syncer = ingest.New(ingest.Options{
		Source: src, Store: st, Ecosystems: cfg.Ecosystems, Log: opts.Log,
		// A changed advisory is matched again; after a bootstrap, everything is.
		Changed: func(ctx context.Context, tx pgx.Tx, advisories []string) error {
			for _, a := range advisories {
				if err := queue.Enqueue(ctx, tx, jobs.Spec{Kind: match.KindAdvisory, Key: a}); err != nil {
					return err //nolint:wrapcheck // Says what failed.
				}
			}
			return v.indexer.Enqueue(ctx, tx)
		},
		Bootstrapped: func(ctx context.Context, _ string) error {
			if err := v.indexer.Enqueue(ctx, pool); err != nil {
				return err //nolint:wrapcheck // Says what failed.
			}
			return queue.Enqueue(ctx, pool, jobs.Spec{Kind: match.KindAll, Key: "all"})
		},
	})
	return v, nil
}

// onNewVersions has new catalog versions matched, in the transaction that
// records them.
func (v *vulnParts) onNewVersions(ctx context.Context, tx pgx.Tx, ids []int64) error {
	if v == nil {
		return nil
	}
	return v.queue.Enqueue(ctx, tx, jobs.Spec{Kind: match.KindVersions, Payload: match.VersionsPayload{VersionIDs: ids}}) //nolint:wrapcheck // Says what failed.
}

// regroup has every catalog version matched again if some findings are
// not grouped yet (migration 0012): matching groups them.
func (v *vulnParts) regroup(ctx context.Context, pool *pgxpool.Pool) error {
	if v == nil {
		return nil
	}
	ungrouped, err := v.match.Store.Ungrouped(ctx)
	if err != nil || !ungrouped {
		return err //nolint:wrapcheck // Says what failed.
	}
	return v.queue.Enqueue(ctx, pool, jobs.Spec{Kind: match.KindAll, Key: "all"}) //nolint:wrapcheck // Says what failed.
}

// indexAdvisories builds the snapshot's advisory index from the vuln
// module, now and whenever advisories change. Without the vuln module
// there is no index.
func (v *vulnParts) indexAdvisories(ctx context.Context, pool *pgxpool.Pool, store index.Store, log *slog.Logger) error {
	if v == nil {
		return nil
	}
	v.indexer = index.New(v.match.Store, store, v.queue, log)
	return v.indexer.Enqueue(ctx, pool) //nolint:wrapcheck // Says what failed.
}

// decideOnMatch has policy decide again the versions matching considered.
func (v *vulnParts) decideOnMatch(d *decide.Decider) {
	if v == nil {
		return
	}
	v.match.Considered = func(ctx context.Context, tx pgx.Tx, ids []int64, why string) error {
		if why == "vex" {
			return d.Versions(ctx, tx, ids, decide.CauseVEX)
		}
		return d.Versions(ctx, tx, ids, decide.CauseFindings)
	}
}

// advisories is what policy rules see of the vuln module, or nil.
func (v *vulnParts) advisories() decide.Advisories {
	if v == nil {
		return nil
	}
	return v.match.Store
}

func (v *vulnParts) matchCatalog(c match.Catalog) {
	if v == nil {
		return
	}
	v.match.Catalog = c
	v.matcher = match.New(v.match)
}

func (v *vulnParts) kinds() []jobs.Kind {
	if v == nil {
		return nil
	}
	return append([]jobs.Kind{v.syncer.Kind(v.every), v.indexer.Kind()}, v.matcher.Kinds()...)
}

// vexService records VEX statements; nil with vuln disabled.
func (v *vulnParts) vexService() vuln.VEXService {
	if v == nil {
		return nil
	}
	return v.matcher
}

// ingester stores reports from other tools; nil with vuln disabled.
func (v *vulnParts) ingester() vuln.Ingester {
	if v == nil {
		return nil
	}
	return v.matcher
}

func (v *vulnParts) reports() vuln.Reports {
	if v == nil {
		return nil
	}
	return v.match.Store
}

func (v *vulnParts) feeds() api.VulnFeeds {
	if v == nil {
		return nil
	}
	return v.status
}

// osvTimeout bounds each OSV metadata request; bulk downloads get longer
// (internal/cp/vuln/osv).
const osvTimeout = 30 * time.Second

// upstreamTimeout bounds one request to a registry for release data.
const upstreamTimeout = 30 * time.Second

// vulnFeeds reports every configured feed, including those never synced.
type vulnFeeds struct {
	store      *vulnstore.Store
	ecosystems []string
}

func (v vulnFeeds) Feeds(ctx context.Context) ([]vuln.Feed, int64, error) {
	stored, n, err := v.store.Feeds(ctx)
	if err != nil {
		return nil, 0, err //nolint:wrapcheck // Already wrapped.
	}
	out := make([]vuln.Feed, 0, len(v.ecosystems))
	for _, eco := range v.ecosystems {
		f := vuln.Feed{Ecosystem: eco}
		for _, s := range stored {
			if s.Ecosystem == eco {
				f = s
			}
		}
		out = append(out, f)
	}
	return out, n, nil
}

// jobCounter reports the queue's jobs to the status endpoint.
type jobCounter struct{ pool *pgxpool.Pool }

func (j jobCounter) Counts(ctx context.Context) ([]jobs.Count, error) {
	return jobs.Counts(ctx, j.pool) //nolint:wrapcheck // Already wrapped.
}

func serve(ctx context.Context, l net.Listener, srv *http.Server) error {
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve %s: %w", l.Addr(), err)
		}
		return nil
	})
	g.Go(func() error {
		<-gctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(gctx), shutdownGrace)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		return nil
	})
	return g.Wait() //nolint:wrapcheck // Each goroutine's error is already wrapped.
}

// database adapts the pool to what the API asks of it.
type database struct{ pool *pgxpool.Pool }

func (d database) SchemaVersion(ctx context.Context) (int64, error) {
	return postgres.SchemaVersion(ctx, d.pool) //nolint:wrapcheck // Already wrapped.
}

func listen(ctx context.Context, addr string, t cpconfig.TLS) (net.Listener, error) {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	if t.Disabled {
		return l, nil
	}
	cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		_ = l.Close() // Already failing.
		return nil, fmt.Errorf("load tls certificate: %w", err)
	}
	return tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), nil
}

// newServer applies CODE-HTTP-1's timeouts.
func newServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
}

// recoverer turns a handler panic into a logged 500 (CODE-ERR-5), except
// net/http's abort sentinel, which must propagate.
func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { //nolint:contextcheck // False positive: r.Context() is used.
			v := recover()
			if v == nil {
				return
			}
			if v == http.ErrAbortHandler { //nolint:errorlint // recover returns the sentinel itself.
				panic(v) //nolint:forbidigo // Re-raise net/http's abort sentinel.
			}
			log.ErrorContext(r.Context(), "handler panic", obs.KeyErr, fmt.Sprint(v), "path", r.URL.Path)
			http.Error(w, "airlock-cp: internal error", http.StatusInternalServerError)
		}()
		next.ServeHTTP(w, r)
	})
}

func retention(r cpconfig.Ledger) gen.Retention {
	days := func(d config.Duration) int64 { return int64(time.Duration(d) / (24 * time.Hour)) }
	return gen.Retention{
		HotDays: days(r.Hot), ArchiveDays: days(r.Archive), DailyDays: days(r.Daily),
		BuildsDays: days(r.Builds), SummaryDays: days(r.Summary),
	}
}

// dryRunner evaluates candidate policies with the decider and the
// ledger's users.
type dryRunner struct {
	decider *decide.Decider
	users   decide.Users
}

func (d dryRunner) DryRun(ctx context.Context, candidate policy.Document) (policy.DryRun, error) {
	return d.decider.DryRun(ctx, candidate, d.users) //nolint:wrapcheck // Says what failed.
}

// releasesModule is the releases job (DESIGN §7.5), if upstream.enabled.
func releasesModule(cfg cpconfig.Upstream, cat catalog.Service, opts Options) ([]jobs.Kind, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	var (
		src catalog.Upstream
		err error
	)
	switch cfg.Source {
	case cpconfig.SourceEcosystems:
		src, err = upstream.Ecosystems()
	default:
		src, err = upstream.Registries(cfg.Registries.ByType(), registries.NewClient(registries.WithTimeout(upstreamTimeout), registries.WithMaxRetries(2)))
	}
	if err != nil {
		return nil, err //nolint:wrapcheck // Says what failed.
	}
	return upstream.NewPoller(upstream.Options{
		Catalog: cat, Source: src, Clock: opts.Clock, Log: opts.Log, Every: cfg.PollEvery.D(), Window: cfg.Window.D(),
	}).Kinds(), nil
}

// archiveModule is the ledger archive: the sweep (which acts only with
// ledger.hot set) and rehydrating. Nil without storage.
func archiveModule(pool *pgxpool.Pool, blobs *blobstore.Store, queue *jobs.Queue, ids id.Generator, cfg cpconfig.Ledger, opts Options) (ledger.Archive, []jobs.Kind) {
	if blobs == nil {
		return nil, nil
	}
	a := archive.New(archive.Options{Pool: pool, Blobs: blobs, Queue: queue, Clock: opts.Clock, IDs: ids, Log: opts.Log, Hot: cfg.Hot.D()})
	return a, a.Kinds()
}

// mountPeople serves the API, the web UI over it, and the health checks.
func mountPeople(mux *http.ServeMux, apiHandler http.Handler, pool *pgxpool.Pool, opts Options) error {
	mux.Handle("/v1/", apiHandler)
	ui, err := web.New(web.Options{API: apiHandler, Log: opts.Log, Clock: opts.Clock})
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	mux.Handle(web.Prefix, ui)
	mux.Handle("GET /{$}", http.RedirectHandler(web.Prefix, http.StatusSeeOther))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n") // Liveness only; nothing to do on a failed write.
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		rctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := pool.Ping(rctx); err != nil {
			http.Error(w, "not ready: database unreachable", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n") // Nothing to do on a failed write.
	})
	return nil
}

// peopleAccounts opens the users file (ADR-0020); nil, and sign-in off,
// without one.
func peopleAccounts(c cpconfig.Auth, log *slog.Logger) (identity.Accounts, error) {
	if c.UsersFile == "" {
		return nil, nil
	}
	f, err := accounts.Open(c.UsersFile, log)
	if err != nil {
		return nil, fmt.Errorf("auth.users_file: %w", err)
	}
	return f, nil
}

// exportsModule is the reports module: the report catalog, and exports,
// which need storage (without it they say so). The export job always
// runs, so an export queued before storage.url was unset fails rather
// than waits.
func exportsModule(pool *pgxpool.Pool, queue *jobs.Queue, ids id.Generator, blobs *blobstore.Store, cfg cpconfig.Storage, opts Options) (reports.Service, []jobs.Kind) {
	s := reportsstore.New(reportsstore.Options{Pool: pool, Queue: queue, Clock: opts.Clock, IDs: ids, Blobs: blobs, LinkTTL: cfg.LinkTTL.D()})
	return s, s.Kinds()
}

// openStorage opens storage.url, or returns nil when it is not set, with
// what closes it.
func openStorage(ctx context.Context, cfg cpconfig.Storage, key ed25519.PrivateKey, opts Options) (*blobstore.Store, func(), error) {
	if !cfg.Enabled() {
		return nil, func() {}, nil
	}
	s, err := blobstore.Open(ctx, blobstore.Options{URL: cfg.URL.Reveal(), SigningKey: key, Clock: opts.Clock})
	if err != nil {
		return nil, nil, fmt.Errorf("storage: %w", err)
	}
	return s, func() { _ = s.Close() }, nil // Nothing to do on shutdown.
}

// mountDownloads serves the store's download links, outside /v1's auth:
// a link is its own credential.
func mountDownloads(mux *http.ServeMux, store *blobstore.Store, log *slog.Logger) {
	if store != nil {
		mux.Handle(blobstore.DownloadPrefix, store.Handler(log))
	}
}
