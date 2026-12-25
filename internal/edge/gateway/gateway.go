package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// Headers the gateway adds toward the engine and, for the request ID, the
// client. Client-sent X-Airlock-* headers are removed first.
const (
	HeaderRequest   = "X-Airlock-Request"
	HeaderPrincipal = "X-Airlock-Principal"
	headerPrefix    = "X-Airlock-"
	// HeaderEngineRequest carries the request ID to the engine, which
	// logs it as its own request_id: the shipper joins the engine's
	// access log to the edge's records on it (docs/engine.md, U2). Any
	// client-sent value is replaced.
	HeaderEngineRequest = "X-Request-Id"
)

// Options configures a Gateway. All fields except AllowAnonymous and
// Projects are required.
type Options struct {
	Engine    *url.URL          // the engine's internal base URL
	Transport http.RoundTripper // toward the engine, with timeouts set
	// AllowAnonymous admits requests without credentials, recorded as
	// anonymous: a rollout switch (identity.allowAnonymous), off by default
	// (ARCH-CFG-2). Invalid credentials are refused either way.
	AllowAnonymous bool
	HelpURL        string // linked from every refusal
	// Projects, if set, says which projects to refuse because they are not
	// registered (identity.requireRegisteredProject, from the snapshot).
	Projects ProjectCheck
	// Classifiers say what each request fetched, for the request log
	// (classify/builtin.Registry).
	Classifiers classify.Registry
	Requests    RecordSink
	// Builds answers Airlock's own build endpoints, BuildPrefix
	// (ADR-0016); nil answers them as not found.
	Builds BuildHandler
	// TrustedProxies are reverse proxies whose X-Forwarded-For is believed
	// for the client's address (edge trusted_proxies).
	TrustedProxies []netip.Prefix
	Log            *slog.Logger
	Clock          clock.Clock
	IDs            id.Generator
	Metrics        prometheus.Registerer
}

// BuildPrefix is the path below which the edge answers build endpoints
// itself, never forwarding to the engine (ARCH-SEC-3).
const BuildPrefix = "/airlock/v1/"

// BuildHandler answers a build endpoint for an identity that names a
// build.
type BuildHandler interface {
	ServeBuild(w http.ResponseWriter, r *http.Request, who identity.Identity, requestID string)
}

// ProjectCheck says whether a project must be refused as unregistered. It
// answers from local state: the request path never waits on the control
// plane (ARCH-PLANE-1).
type ProjectCheck interface {
	Unregistered(project string) bool
}

// Gateway is the edge's http.Handler for package clients.
type Gateway struct {
	proxy          *httputil.ReverseProxy
	allowAnonymous bool
	projects       ProjectCheck
	builds         BuildHandler
	helpURL        string
	proxies        []netip.Prefix
	classifiers    classify.Registry
	requests       RecordSink
	log            *slog.Logger
	clk            clock.Clock
	ids            id.Generator
	metrics        *metrics
}

// New returns a Gateway forwarding to opts.Engine.
func New(opts Options) (*Gateway, error) {
	switch {
	case opts.Engine == nil, opts.Transport == nil, opts.Requests == nil, opts.Log == nil,
		opts.Clock == nil, opts.IDs == nil, opts.Metrics == nil, opts.HelpURL == "", opts.Classifiers == nil:
		return nil, errors.New("gateway: every option except AllowAnonymous and Projects is required")
	}
	m, err := newMetrics(opts.Metrics)
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		allowAnonymous: opts.AllowAnonymous,
		projects:       opts.Projects,
		builds:         opts.Builds,
		helpURL:        opts.HelpURL,
		proxies:        opts.TrustedProxies,
		classifiers:    opts.Classifiers,
		requests:       opts.Requests,
		log:            opts.Log,
		clk:            opts.Clock,
		ids:            opts.IDs,
		metrics:        m,
	}
	engine := opts.Engine
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(engine)
			pr.Out.Host = engine.Host
			if pr.In.URL.Path == cargoConfigPath {
				// rewriteCargoConfig needs the plain body.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		Transport:      opts.Transport,
		ModifyResponse: rewriteCargoConfig,
		ErrorHandler:   g.upstreamError,
	}
	return g, nil
}

// ctxKey carries per-request state to the proxy's error handler.
type ctxKey struct{}

type reqState struct {
	id      string
	eco     string
	rest    string // the path below the ecosystem's prefix
	outcome Outcome
}

// ServeHTTP handles one package client request.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := g.clk.Now()
	st := &reqState{id: g.ids.New(), outcome: OutcomeForwarded}
	st.eco, st.rest = route(r.URL.Path)
	rec := &recorder{ResponseWriter: w}
	rec.Header().Set(HeaderRequest, st.id)
	var who identity.Identity
	var anonymous bool
	// Deferred, so a request the proxy aborts mid-body (it panics with
	// http.ErrAbortHandler) is still recorded; the panic then continues.
	defer func() { g.finish(r, rec, st, start, who, anonymous) }()
	who, anonymous = g.serve(rec, r, st)
}

// finish records the request in metrics and the request log.
func (g *Gateway) finish(r *http.Request, rec *recorder, st *reqState, start time.Time, who identity.Identity, anonymous bool) {
	if rec.status == 0 { // Nothing written: the client went away.
		rec.status = 499
	}
	elapsed := g.clk.Now().Sub(start)
	g.metrics.requests.WithLabelValues(st.eco, string(st.outcome)).Inc()
	g.metrics.duration.WithLabelValues(st.eco).Observe(elapsed.Seconds())
	path := r.URL.Path
	if len(path) > maxLoggedPath {
		path = path[:maxLoggedPath]
	}
	var what classify.Result
	if st.eco != "" {
		what = g.classifiers.Classify(st.eco, st.rest)
	}
	err := g.requests.Write(Record{
		Time: start.UTC(), RequestID: st.id,
		Project: who.Project, Build: who.Build, Anonymous: anonymous,
		Ecosystem: st.eco, Method: r.Method, Path: path,
		Kind: what.Kind, PURL: what.Package, Version: what.Version, Filename: what.Filename,
		Status: rec.status, Bytes: rec.bytes, DurationMS: float64(elapsed.Microseconds()) / 1000,
		Outcome: st.outcome, SourceIP: sourceIP(r, g.proxies), UserAgent: r.UserAgent(),
	})
	if err != nil {
		g.metrics.logErrs.Inc()
		g.log.ErrorContext(r.Context(), "request log write failed", obs.KeyRequestID, st.id, obs.KeyErr, err)
	}
}

// serve decides and acts; ServeHTTP records. It returns the identity it
// admitted the request under.
func (g *Gateway) serve(w http.ResponseWriter, r *http.Request, st *reqState) (identity.Identity, bool) {
	if g.builds != nil && strings.HasPrefix(r.URL.Path, BuildPrefix) {
		return g.serveBuild(w, r, st), false
	}
	if st.eco == "" {
		st.outcome = OutcomeNotFound
		g.refuse(w, st.outcome, st.id, "", "")
		return identity.Identity{}, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		st.outcome = OutcomeMethod
		g.refuse(w, st.outcome, st.id, st.eco, r.Method)
		return identity.Identity{}, false
	}
	who, anonymous, err := g.identify(r)
	if err != nil {
		st.outcome = OutcomeInvalidIdentity
		if errors.Is(err, errNoIdentity) {
			st.outcome = OutcomeNoIdentity
		}
		g.refuse(w, st.outcome, st.id, st.eco, err.Error())
		return identity.Identity{}, false
	}
	if !anonymous && g.projects != nil && g.projects.Unregistered(who.Project) {
		st.outcome = OutcomeUnregistered
		g.refuse(w, st.outcome, st.id, st.eco, who.Project)
		return who, false
	}

	out := r.Clone(context.WithValue(r.Context(), ctxKey{}, st))
	out.Header.Del("Authorization")
	out.Header.Del("Proxy-Authorization")
	for k := range out.Header {
		if strings.HasPrefix(k, headerPrefix) {
			out.Header.Del(k)
		}
	}
	out.Header.Set(HeaderRequest, st.id)
	out.Header.Set(HeaderEngineRequest, st.id)
	principal := identity.Anonymous
	if !anonymous {
		principal = who.String()
	}
	out.Header.Set(HeaderPrincipal, principal)
	g.proxy.ServeHTTP(w, out)
	return who, anonymous
}

// serveBuild admits a build endpoint request as a package request is
// admitted, but only for an identity that names a build.
func (g *Gateway) serveBuild(w http.ResponseWriter, r *http.Request, st *reqState) identity.Identity {
	raw, present, err := credential(r.Header)
	if err == nil && !present {
		err = errNoIdentity
	}
	var who identity.Identity
	if err == nil {
		who, err = identity.Parse(raw)
	}
	switch {
	case errors.Is(err, errNoIdentity):
		st.outcome = OutcomeNoIdentity
		g.refuse(w, st.outcome, st.id, "", "")
		return identity.Identity{}
	case err != nil:
		st.outcome = OutcomeInvalidIdentity
		g.refuse(w, st.outcome, st.id, "", strings.TrimPrefix(err.Error(), identity.ErrInvalid.Error()+": "))
		return identity.Identity{}
	case who.Build == "":
		st.outcome = OutcomeInvalidIdentity
		g.refuse(w, st.outcome, st.id, "", "build endpoints need <project>~<build>, and "+who.String()+" names no build")
		return who
	case g.projects != nil && g.projects.Unregistered(who.Project):
		st.outcome = OutcomeUnregistered
		g.refuse(w, st.outcome, st.id, "", who.Project)
		return who
	}
	st.outcome = OutcomeBuild
	g.builds.ServeBuild(w, r, who, st.id)
	return who
}

var errNoIdentity = errors.New("no identity")

// identify returns the request's identity, or anonymous=true when it has
// none and anonymous requests are admitted.
func (g *Gateway) identify(r *http.Request) (identity.Identity, bool, error) {
	raw, present, err := credential(r.Header)
	switch {
	case err != nil:
		return identity.Identity{}, false, err
	case !present && g.allowAnonymous:
		return identity.Identity{}, true, nil
	case !present:
		return identity.Identity{}, false, errNoIdentity
	}
	who, err := identity.Parse(raw)
	if err != nil {
		// Strip the sentinel's prefix: the refusal already says it is invalid.
		msg := strings.TrimPrefix(err.Error(), identity.ErrInvalid.Error()+": ")
		return identity.Identity{}, false, errors.New(msg)
	}
	return who, false, nil
}

// upstreamError handles failures reaching the engine or rewriting its
// response. It fails closed (ARCH-FAIL-2).
func (g *Gateway) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	st, ok := r.Context().Value(ctxKey{}).(*reqState)
	if !ok { // Not reachable: serve always sets it. Fail closed regardless.
		st = &reqState{}
	}
	if r.Context().Err() != nil {
		st.outcome = OutcomeClientClosed
		return
	}
	st.outcome = OutcomeUpstreamError
	g.log.WarnContext(r.Context(), "engine request failed",
		obs.KeyRequestID, st.id, obs.KeyEcosystem, st.eco, obs.KeyErr, err)
	g.refuse(w, st.outcome, st.id, st.eco, "")
}

// sourceIP is the client's address: the connection's peer, or, when the
// peer is a trusted proxy, the nearest address in X-Forwarded-For that is
// not one (proxies append, so earlier entries are the client's to forge).
func sourceIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !within(peer, trusted) {
		return host
	}
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(h, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break // Not an address: what came before cannot be trusted.
		}
		if !within(a.Unmap(), trusted) {
			return a.Unmap().String()
		}
		host = a.Unmap().String()
	}
	return host
}

func within(a netip.Addr, prefixes []netip.Prefix) bool {
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
