// Package app runs airlock-edge: it builds the gateway from configuration
// and serves it, with an admin listener for /healthz, /readyz and /metrics
// (ARCH-OBS-1). cmd/airlock-edge only parses flags and calls Run.
//
// Outbound dependency: the engine, for client requests (through the
// gateway) and for readiness. Timeouts: dial engine.dial_timeout, first
// response byte engine.response_header_timeout, readiness check 3 s
// (ARCH-FAIL-1). Failure: client requests fail closed with a 502 from the
// gateway; /readyz reports 503.
//
// Outbound dependency, when control_plane.url is set: airlock-cp, for
// usage events, never on the request path (ARCH-PLANE-1). Timeout 30 s per
// delivery. Failure: events wait in the spool and are retried with backoff;
// client requests are unaffected.
package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"

	"github.com/michaelwinser/airlock/internal/edge/builds"
	"github.com/michaelwinser/airlock/internal/edge/classify/builtin"
	"github.com/michaelwinser/airlock/internal/edge/edgeconfig"
	"github.com/michaelwinser/airlock/internal/edge/gateway"
	"github.com/michaelwinser/airlock/internal/edge/shipper"
	"github.com/michaelwinser/airlock/internal/edge/snapsync"
	"github.com/michaelwinser/airlock/internal/edge/spool"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/secret"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// shutdownGrace is how long in-flight requests get to finish on shutdown.
const shutdownGrace = 10 * time.Second

// Options are Run's dependencies.
type Options struct {
	Config edgeconfig.Config
	Log    *slog.Logger
	Stdout io.Writer // the request log when request_log.path is "-"
	Clock  clock.Clock
	// Ready, if set, is called with the bound addresses once both
	// listeners accept connections (for tests and ":0" ports).
	Ready func(public, admin net.Addr)
}

// Run serves until ctx is done, then shuts down gracefully.
func Run(ctx context.Context, opts Options) error {
	cfg := opts.Config
	engineURL, err := url.Parse(cfg.Engine.URL)
	if err != nil {
		return fmt.Errorf("engine url: %w", err)
	}
	reqLog, closeLog, err := openRequestLog(cfg.RequestLog.Path, opts.Stdout)
	if err != nil {
		return err
	}
	defer closeLog()

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	transport := engineTransport(cfg.Engine)
	ship, syncer, err := connect(cfg, opts, reg)
	if err != nil {
		return err
	}
	sinks := multiSink{gateway.NewJSONLog(reqLog)}
	if ship != nil {
		sinks = append(sinks, ship)
	}
	var projects gateway.ProjectCheck
	if syncer != nil { // Not a typed nil in the interface.
		projects = syncer
	}
	enf, err := maybeEnforce(cfg, syncer, ship, opts, reg)
	if err != nil {
		return err
	}
	var buildUploads gateway.BuildHandler
	if ship != nil { // Build uploads reach the control plane only through the shipper.
		buildUploads = builds.New(builds.Options{Ship: ship.Notice, Clock: opts.Clock, IDs: id.NewULID(opts.Clock), Log: opts.Log, Metrics: reg})
	}
	proxies, err := cfg.Proxies()
	if err != nil {
		return err //nolint:wrapcheck // Validated already; says which key.
	}
	gw, err := gateway.New(gateway.Options{
		TrustedProxies: proxies, Engine: engineURL, Transport: transport, AllowAnonymous: cfg.Identity.AllowAnonymous, Projects: projects,
		HelpURL: cfg.HelpURL, Classifiers: builtin.Registry(), Requests: sinks, Builds: buildUploads, Log: opts.Log,
		Clock: opts.Clock, IDs: id.NewULID(opts.Clock), Metrics: reg,
	})
	if err != nil {
		return fmt.Errorf("build gateway: %w", err)
	}
	if cfg.Identity.AllowAnonymous {
		opts.Log.WarnContext(ctx, "anonymous package requests are admitted (identity.allow_anonymous)")
	}

	public, err := listen(ctx, cfg.Listen, cfg.TLS)
	if err != nil {
		return err
	}
	admin, err := listen(ctx, cfg.AdminListen, edgeconfig.TLS{Disabled: true})
	if err != nil {
		_ = public.Close() // Already failing; the listen error is the one to report.
		return err
	}
	servers := []*http.Server{
		newServer(recoverer(opts.Log, gw), opts.Log, true),
		newServer(adminMux(reg, engineURL, transport), opts.Log, false),
	}
	listeners := []net.Listener{public, admin}
	if enf != nil {
		l, err := listen(ctx, cfg.Admission.Listen, edgeconfig.TLS{Disabled: true})
		if err != nil {
			closeAll(listeners)
			return err
		}
		servers = append(servers, newServer(recoverer(opts.Log, enf.admission), opts.Log, false))
		listeners = append(listeners, l)
		defer enf.start(ctx)()
	}
	if opts.Ready != nil {
		opts.Ready(public.Addr(), admin.Addr())
	}
	opts.Log.InfoContext(ctx, "edge serving", "listen", public.Addr().String(), "admin_listen", admin.Addr().String(),
		"engine", engineURL.Redacted(), "tls", !cfg.TLS.Disabled)

	defer startShipping(ctx, ship)()
	defer startSyncing(ctx, syncer)()
	return serve(ctx, servers, listeners)
}

// serve runs each server on its listener until ctx is done, then shuts
// them all down.
func serve(ctx context.Context, servers []*http.Server, listeners []net.Listener) error {
	g, gctx := errgroup.WithContext(ctx)
	for i, srv := range servers {
		g.Go(func() error {
			if err := srv.Serve(listeners[i]); !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve %s: %w", listeners[i].Addr(), err)
			}
			return nil
		})
	}
	g.Go(func() error {
		<-gctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(gctx), shutdownGrace)
		defer cancel()
		var errs []error
		for _, srv := range servers {
			if err := srv.Shutdown(sctx); err != nil {
				errs = append(errs, fmt.Errorf("shutdown: %w", err))
			}
		}
		return errors.Join(errs...)
	})
	return g.Wait() //nolint:wrapcheck // Each goroutine's error is already wrapped.
}

func listen(ctx context.Context, addr string, t edgeconfig.TLS) (net.Listener, error) {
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

// newServer applies CODE-HTTP-1's timeouts. The package-client server has
// no WriteTimeout: artifact bodies stream for as long as they take.
func newServer(h http.Handler, log *slog.Logger, streaming bool) *http.Server {
	s := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	if !streaming {
		s.WriteTimeout = 30 * time.Second
	}
	return s
}

func engineTransport(e edgeconfig.Engine) *http.Transport {
	return &http.Transport{
		Proxy:                 nil, // Never route engine traffic through an environment proxy.
		DialContext:           (&net.Dialer{Timeout: e.DialTimeout.D(), KeepAlive: 30 * time.Second}).DialContext,
		ResponseHeaderTimeout: e.ResponseHeaderTimeout.D(),
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   64,
		ForceAttemptHTTP2:     false,
	}
}

func adminMux(reg *prometheus.Registry, engine *url.URL, rt http.RoundTripper) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n") // Liveness only; nothing to do on a failed write.
	})
	client := &http.Client{Transport: rt, Timeout: 3 * time.Second}
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := engineHealthy(r.Context(), client, engine); err != nil {
			http.Error(w, "not ready: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n") // Nothing to do on a failed write.
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return mux
}

func engineHealthy(ctx context.Context, c *http.Client, engine *url.URL) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, engine.JoinPath("health").String(), nil)
	if err != nil {
		return fmt.Errorf("engine health request: %w", err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("engine unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // Status is all we need.
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("engine health: status %d", resp.StatusCode)
	}
	return nil
}

// recoverer turns a handler panic into a logged 500 (CODE-ERR-5), except
// net/http's abort sentinel, which must propagate to drop the connection.
func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { //nolint:contextcheck // False positive: r.Context() is passed to onPanic.
			if v := recover(); v != nil {
				onPanic(r.Context(), log, w, v)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func onPanic(ctx context.Context, log *slog.Logger, w http.ResponseWriter, v any) {
	if v == http.ErrAbortHandler { //nolint:errorlint // recover returns the sentinel itself.
		panic(v) //nolint:forbidigo // Re-raise net/http's abort sentinel.
	}
	log.ErrorContext(ctx, "handler panic", obs.KeyErr, fmt.Sprint(v), obs.KeyRequestID, w.Header().Get(gateway.HeaderRequest))
	http.Error(w, "airlock: internal error", http.StatusInternalServerError)
}

// openRequestLog returns the request log writer and a function closing it.
func openRequestLog(path string, stdout io.Writer) (io.Writer, func(), error) {
	if path == "-" {
		return stdout, func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640) //nolint:gosec // G304: operator-configured path.
	if err != nil {
		return nil, nil, fmt.Errorf("open request log: %w", err)
	}
	return f, func() { _ = f.Close() }, nil // Closed at exit; writes were already reported.
}

// multiSink writes each record to every sink.
type multiSink []gateway.RecordSink

func (m multiSink) Write(rec gateway.Record) error {
	var errs []error
	for _, s := range m {
		if err := s.Write(rec); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// startShipping runs ship, if any, and returns the function that stops
// it. The shipper outlives the servers (Run defers the stop), so that
// requests finishing during shutdown still reach the spool.
func startShipping(ctx context.Context, ship *shipper.Shipper) (stop func()) {
	if ship == nil {
		return func() {}
	}
	shipCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		ship.Run(shipCtx)
	}()
	return func() { cancel(); <-done }
}

func startSyncing(ctx context.Context, s *snapsync.Syncer) (stop func()) {
	if s == nil {
		return func() {}
	}
	syncCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(syncCtx)
	}()
	return func() { cancel(); <-done }
}

// connect builds the shipper and the snapshot syncer, which share the
// edge's control plane client, or returns nils when no control plane is
// configured.
func connect(cfg edgeconfig.Config, opts Options, reg prometheus.Registerer) (*shipper.Shipper, *snapsync.Syncer, error) {
	cp := cfg.ControlPlane
	if cp.URL == "" {
		opts.Log.Warn("no control_plane.url: usage is recorded only in the request log, and there is no snapshot")
		return nil, nil, nil
	}
	client, token, err := controlPlaneClient(cp)
	if err != nil {
		return nil, nil, err
	}
	base := strings.TrimSuffix(cp.URL, "/")
	pub, err := snapshot.LoadPublicKey(cp.SnapshotPublicKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("control_plane.snapshot_public_key_file: %w", err)
	}
	syncer, err := snapsync.New(snapsync.Options{
		URL: base, Client: client, Token: token, PublicKey: pub, Path: cfg.Snapshot.Path,
		Interval: time.Duration(cfg.Snapshot.Interval), Clock: opts.Clock, Log: opts.Log, Metrics: reg,
	})
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // Says what failed.
	}
	ship, err := newShipper(cfg, opts, reg, base, client, token)
	if err != nil {
		return nil, nil, err
	}
	return ship, syncer, nil
}

// controlPlaneClient is the HTTP client and token for the control plane.
func controlPlaneClient(cp edgeconfig.ControlPlane) (*http.Client, secret.String, error) {
	raw, err := os.ReadFile(cp.TokenFile)
	if err != nil {
		return nil, secret.String{}, fmt.Errorf("read control_plane.token_file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return nil, secret.String{}, fmt.Errorf("control_plane.token_file %s is empty: issue a token with airlockctl edge token --out", cp.TokenFile)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if cp.CAFile != "" {
		pem, err := os.ReadFile(cp.CAFile)
		if err != nil {
			return nil, secret.String{}, fmt.Errorf("read control_plane.ca_file: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, secret.String{}, fmt.Errorf("control_plane.ca_file %s holds no PEM certificates", cp.CAFile)
		}
	}
	client := &http.Client{
		Timeout: 30 * time.Second, // A request that takes longer is retried by the caller.
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
			IdleConnTimeout:     90 * time.Second,
		},
	}
	return client, secret.New(token), nil
}

// newShipper builds the shipper.
func newShipper(cfg edgeconfig.Config, opts Options, reg prometheus.Registerer, base string, client *http.Client, token secret.String) (*shipper.Shipper, error) {
	sender, err := shipper.NewHTTPSender(base, client, token)
	if err != nil {
		return nil, err //nolint:wrapcheck // Already says what failed.
	}
	sp, err := spool.Open(spool.Options{
		Dir: cfg.Spool.Dir, MaxBytes: cfg.Spool.MaxBytes, MaxRecords: shipper.MaxBatch, IDs: id.NewULID(opts.Clock),
	})
	if err != nil {
		return nil, fmt.Errorf("open spool: %w", err)
	}
	return shipper.New(shipper.Options{
		Spool: sp, Sender: sender, EngineLog: cfg.Engine.AccessLog, Clock: opts.Clock, Log: opts.Log, Metrics: reg,
	}), nil
}
