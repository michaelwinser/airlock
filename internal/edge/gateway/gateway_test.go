package gateway_test

import (
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/builtin"
	"github.com/michaelwinser/airlock/internal/edge/gateway"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id/idtest"
	"github.com/michaelwinser/airlock/internal/shared/identity"
)

const helpURL = "https://help.example/airlock"

// engine is a fake engine that records what reaches it.
type engine struct {
	mu   sync.Mutex // guards seen
	seen []*http.Request
	srv  *httptest.Server
}

func newEngine(t *testing.T, cargoConfig string) *engine {
	t.Helper()
	e := &engine{}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.seen = append(e.seen, r.Clone(r.Context()))
		e.mu.Unlock()
		if r.URL.Path == "/cargo/config.json" {
			w.Header().Set("ETag", `"engine-etag"`)
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				_, _ = io.WriteString(zw, cargoConfig)
				_ = zw.Close()
				return
			}
			_, _ = io.WriteString(w, cargoConfig)
			return
		}
		w.Header().Set("ETag", `"engine-etag"`)
		_, _ = io.WriteString(w, "engine body for "+r.URL.Path)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *engine) requests() []*http.Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]*http.Request(nil), e.seen...)
}

type sink struct {
	mu   sync.Mutex // guards recs
	recs []gateway.Record
}

func (s *sink) Write(r gateway.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = append(s.recs, r)
	return nil
}

func (s *sink) only(t *testing.T) gateway.Record {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recs) != 1 {
		t.Fatalf("got %d request records, want 1: %+v", len(s.recs), s.recs)
	}
	return s.recs[0]
}

type harness struct {
	gw     *gateway.Gateway
	engine *engine
	log    *sink
	reg    *prometheus.Registry
	clk    *clocktest.Fake
}

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func newHarness(t *testing.T, mod func(*gateway.Options)) *harness {
	t.Helper()
	h := &harness{
		engine: newEngine(t, `{"dl":"https://airlock.example/cargo/dl","api":"https://airlock.example/cargo"}`),
		log:    &sink{},
		reg:    prometheus.NewRegistry(),
		clk:    clocktest.New(t0),
	}
	u, err := url.Parse(h.engine.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	opts := gateway.Options{
		Engine:    u,
		Transport: h.engine.srv.Client().Transport,
		HelpURL:   helpURL,
		Requests:  h.log,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:     h.clk,
		IDs:       &idtest.Sequence{Prefix: "req"},
		Metrics:   h.reg,

		Classifiers: builtin.Registry(),
	}
	if mod != nil {
		mod(&opts)
	}
	h.gw, err = gateway.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// result is a gateway response with its body read.
type result struct {
	StatusCode    int
	Header        http.Header
	ContentLength int64
}

// do sends a request through the gateway and returns the response and its
// body.
func (h *harness) do(t *testing.T, method, path string, header http.Header) (result, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
	req.RemoteAddr = "192.0.2.7:5555"
	req.Header.Set("User-Agent", "test-client/1.0")
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	w := httptest.NewRecorder()
	h.gw.ServeHTTP(w, req)
	return result{StatusCode: w.Code, Header: w.Header(), ContentLength: int64(w.Body.Len())}, w.Body.String()
}

func basic(user string) http.Header {
	return http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(user+":x"))}}
}

func auth(v string) http.Header { return http.Header{"Authorization": {v}} }

func TestForwardsEachCredentialForm(t *testing.T) {
	t.Parallel()
	meta := func(purl string) classify.Result { return classify.Result{Kind: classify.KindMetadata, Package: purl} }
	tests := []struct {
		name, path, principal, project, build, eco string
		header                                     http.Header
		what                                       classify.Result
	}{
		{"basic (pip, go, bundler)", "/pypi/simple/six/", "payments~b1", "payments", "b1", "pypi", basic("payments~b1"), meta("pkg:pypi/six")},
		{"bearer (npm)", "/npm/left-pad", "payments~b1", "payments", "b1", "npm", auth("Bearer payments~b1"), meta("pkg:npm/left-pad")},
		{"bearer, lowercase scheme", "/npm/left-pad", "payments", "payments", "", "npm", auth("bearer payments"), meta("pkg:npm/left-pad")},
		{"bare token (cargo)", "/cargo/ab/cd/abcd", "payments~b1", "payments", "b1", "cargo", auth("payments~b1"), meta("pkg:cargo/abcd")},
		{"percent-encoded slash (.netrc)", "/go/rsc.io/quote/@v/list", "team-a/api~7", "team-a/api", "7", "golang", basic("team-a%2Fapi~7"), meta("pkg:golang/rsc.io/quote")},
		{"gem", "/gem/info/rake", "app", "app", "", "gem", basic("app"), meta("pkg:gem/rake")},
		{
			"artifact", "/npm/left-pad/-/left-pad-1.3.0.tgz", "app", "app", "", "npm", auth("Bearer app"),
			classify.Result{Kind: classify.KindArtifact, Package: "pkg:npm/left-pad", Version: "1.3.0", Filename: "left-pad-1.3.0.tgz"},
		},
		{"index root", "/gem/versions", "app", "app", "", "gem", basic("app"), classify.Other},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			resp, got := h.do(t, http.MethodGet, tc.path, tc.header)
			if resp.StatusCode != http.StatusOK || got != "engine body for "+tc.path {
				t.Fatalf("status %d body %q, want 200 from the engine", resp.StatusCode, got)
			}
			if got := resp.Header.Get(gateway.HeaderRequest); got != "req-1" {
				t.Errorf("client %s = %q, want req-1", gateway.HeaderRequest, got)
			}
			checkForwarded(t, h.engine, tc.principal)
			want := gateway.Record{
				Time: t0, RequestID: "req-1", Project: tc.project, Build: tc.build, Ecosystem: tc.eco,
				Method: http.MethodGet, Path: tc.path,
				Kind: tc.what.Kind, PURL: tc.what.Package, Version: tc.what.Version, Filename: tc.what.Filename,
				Status: 200, Bytes: int64(len("engine body for " + tc.path)),
				Outcome: gateway.OutcomeForwarded, SourceIP: "192.0.2.7", UserAgent: "test-client/1.0",
			}
			if diff := cmp.Diff(want, h.log.only(t)); diff != "" {
				t.Errorf("request record (-want +got):\n%s", diff)
			}
		})
	}
}

// checkForwarded: the engine saw exactly one request, carrying the
// gateway's headers and not the client's credentials.
func checkForwarded(t *testing.T, e *engine, principal string) {
	t.Helper()
	reqs := e.requests()
	if len(reqs) != 1 {
		t.Fatalf("engine saw %d requests, want 1", len(reqs))
	}
	in := reqs[0]
	if in.Header.Get("Authorization") != "" {
		t.Errorf("engine received the client's Authorization header")
	}
	if got := in.Header.Get(gateway.HeaderPrincipal); got != principal {
		t.Errorf("engine %s = %q, want %q", gateway.HeaderPrincipal, got, principal)
	}
	if got := in.Header.Get(gateway.HeaderRequest); got != "req-1" {
		t.Errorf("engine %s = %q, want req-1", gateway.HeaderRequest, got)
	}
}

func checkContains(t *testing.T, body string, want []string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Errorf("body %q does not contain %q", body, s)
		}
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, method, path string
		header             http.Header
		status             int
		outcome            gateway.Outcome
		contains           []string
	}{
		{
			name: "no identity, pip", method: "GET", path: "/pypi/simple/six/",
			status: 401, outcome: gateway.OutcomeNoIdentity,
			contains: []string{"does not say which project", "airlockctl setup pypi --project <project>", "request req-1", helpURL},
		},
		{
			name: "invalid identity", method: "GET", path: "/gem/info/rake", header: basic("Payments"),
			status: 401, outcome: gateway.OutcomeInvalidIdentity,
			contains: []string{"not valid", `project "Payments"`, "airlockctl setup gem"},
		},
		{
			name: "malformed basic", method: "GET", path: "/gem/info/rake", header: auth("Basic !!!"),
			status: 401, outcome: gateway.OutcomeInvalidIdentity, contains: []string{"malformed"},
		},
		{
			name: "unknown scheme", method: "GET", path: "/go/x/@v/list", header: auth("Digest abc"),
			status: 401, outcome: gateway.OutcomeInvalidIdentity, contains: []string{"malformed"},
		},
		{
			name: "write method", method: "PUT", path: "/npm/left-pad", header: auth("Bearer app"),
			status: 405, outcome: gateway.OutcomeMethod, contains: []string{"used PUT", "GET or HEAD"},
		},
	}
	for _, p := range []string{"/", "/ui", "/ui/analytics", "/api/packages", "/_internal/x", "/metrics", "/health", "/stats", "/npm", "/npmx/a"} {
		tests = append(tests, struct {
			name, method, path string
			header             http.Header
			status             int
			outcome            gateway.Outcome
			contains           []string
		}{"engine path " + p, "GET", p, auth("Bearer app"), 404, gateway.OutcomeNotFound, []string{"no packages at this path", "/npm/, /pypi/"}})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			resp, got := h.do(t, tc.method, tc.path, tc.header)
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d, want %d; body %q", resp.StatusCode, tc.status, got)
			}
			checkContains(t, got, tc.contains)
			if n := len(h.engine.requests()); n != 0 {
				t.Errorf("engine saw %d requests, want none", n)
			}
			if rec := h.log.only(t); rec.Outcome != tc.outcome || rec.Status != tc.status {
				t.Errorf("record outcome %q status %d, want %q %d", rec.Outcome, rec.Status, tc.outcome, tc.status)
			}
			if tc.status == 401 && resp.Header.Get("WWW-Authenticate") == "" {
				t.Errorf("401 without WWW-Authenticate: Cargo will not retry with its token")
			}
		})
	}
}

func TestNPMRefusalIsJSON(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	resp, raw := h.do(t, http.MethodGet, "/npm/left-pad", nil)
	// npm hides 401 bodies behind a canned password message; a 403's
	// "error" field is shown.
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("npm refusal status %d, want 403", resp.StatusCode)
	}
	var doc struct{ Error string }
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("npm refusal is not JSON: %v", err)
	}
	// npm appends the body's "error" field to its own message.
	if !strings.Contains(doc.Error, "airlockctl setup npm") {
		t.Errorf("error = %q", doc.Error)
	}
}

func TestAllowAnonymous(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(o *gateway.Options) { o.AllowAnonymous = true })
	resp, _ := h.do(t, http.MethodGet, "/npm/left-pad", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	if got := h.engine.requests()[0].Header.Get(gateway.HeaderPrincipal); got != "anonymous:" {
		t.Errorf("principal %q, want anonymous:", got)
	}
	if rec := h.log.only(t); !rec.Anonymous || rec.Project != "" {
		t.Errorf("record %+v, want anonymous with no project", rec)
	}
	// Invalid credentials are still refused: they are a misconfiguration.
	if resp, _ := h.do(t, http.MethodGet, "/gem/info/rake", basic("NotValid")); resp.StatusCode != 401 {
		t.Errorf("invalid identity with AllowAnonymous: status %d, want 401", resp.StatusCode)
	}
}

func TestStripsClientSentAirlockHeaders(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	hdr := auth("Bearer real")
	hdr.Set(gateway.HeaderPrincipal, "spoofed")
	hdr.Set(gateway.HeaderRequest, "spoofed")
	hdr.Set("X-Airlock-Other", "x")
	hdr.Set("Proxy-Authorization", "Basic eDp5")
	hdr.Set(gateway.HeaderEngineRequest, "spoofed")
	_, _ = h.do(t, http.MethodGet, "/npm/left-pad", hdr)
	in := h.engine.requests()[0]
	if in.Header.Get(gateway.HeaderPrincipal) != "real" || in.Header.Get(gateway.HeaderRequest) != "req-1" ||
		in.Header.Values(gateway.HeaderEngineRequest)[0] != "req-1" || len(in.Header.Values(gateway.HeaderEngineRequest)) != 1 {
		t.Errorf("engine got principal %q request %q engine request %q", in.Header.Get(gateway.HeaderPrincipal),
			in.Header.Get(gateway.HeaderRequest), in.Header.Values(gateway.HeaderEngineRequest))
	}
	if in.Header.Get("X-Airlock-Other") != "" || in.Header.Get("Proxy-Authorization") != "" {
		t.Errorf("client headers reached the engine: %v", in.Header)
	}
}

func TestHEAD(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	if resp, _ := h.do(t, http.MethodHead, "/gem/gems/rake-13.2.1.gem", basic("app")); resp.StatusCode != 200 {
		t.Errorf("HEAD status %d, want 200", resp.StatusCode)
	}
}

func TestCargoConfigGetsAuthRequired(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	hdr := auth("app~1")
	hdr.Set("Accept-Encoding", "gzip")
	resp, raw := h.do(t, http.MethodGet, "/cargo/config.json", hdr)
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("config.json %q: %v", raw, err)
	}
	want := map[string]any{"dl": "https://airlock.example/cargo/dl", "api": "https://airlock.example/cargo", "auth-required": true}
	if diff := cmp.Diff(want, doc); diff != "" {
		t.Errorf("config.json (-want +got):\n%s", diff)
	}
	if resp.Header.Get("ETag") != "" {
		t.Errorf("rewritten config.json kept the engine's ETag")
	}
	if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(raw)) {
		t.Errorf("Content-Length %q, body %d bytes", resp.Header.Get("Content-Length"), len(raw))
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" {
		t.Errorf("rewritten config.json has Content-Encoding %q", ce)
	}
	// Other Cargo paths pass through untouched.
	other, _ := h.do(t, http.MethodGet, "/cargo/ab/cd/abcd", auth("app~1"))
	if other.Header.Get("ETag") != `"engine-etag"` {
		t.Errorf("index file lost its ETag")
	}
}

func TestBadCargoConfigFailsClosed(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]string{
		"not JSON":  "<html>",
		"too large": `{"dl":"` + strings.Repeat("x", 70<<10) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			e := newEngine(t, cfg)
			u, _ := url.Parse(e.srv.URL)
			gw, err := gateway.New(gateway.Options{
				Engine: u, Transport: e.srv.Client().Transport, HelpURL: helpURL, Requests: h.log,
				Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: h.clk, IDs: &idtest.Sequence{Prefix: "req"}, Metrics: prometheus.NewRegistry(),
				Classifiers: builtin.Registry(),
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/cargo/config.json", nil)
			req.Header.Set("Authorization", "app")
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)
			if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "unavailable") {
				t.Errorf("status %d body %q, want 502 explaining the service is unavailable", w.Code, w.Body.String())
			}
			if rec := h.log.only(t); rec.Outcome != gateway.OutcomeUpstreamError {
				t.Errorf("outcome %q", rec.Outcome)
			}
		})
	}
}

func TestEngineDownFailsClosed(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	reg := prometheus.NewRegistry()
	dead := httptest.NewServer(http.NotFoundHandler())
	u, _ := url.Parse(dead.URL)
	dead.Close()
	gw, err := gateway.New(gateway.Options{
		Engine: u, Transport: &http.Transport{}, HelpURL: helpURL, Requests: h.log,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: h.clk, IDs: &idtest.Sequence{Prefix: "req"}, Metrics: reg,
		Classifiers: builtin.Registry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/pypi/simple/six/", nil)
	req.Header.Set("Authorization", "Bearer app")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "request req-1") {
		t.Errorf("status %d body %q", w.Code, w.Body.String())
	}
	if c := count(t, reg, "pypi", gateway.OutcomeUpstreamError); c != 1 {
		t.Errorf("upstream_error count %v, want 1", c)
	}
}

func TestMetricsCountOutcomes(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	_, _ = h.do(t, http.MethodGet, "/npm/a", auth("Bearer app"))
	_, _ = h.do(t, http.MethodGet, "/npm/a", nil)
	_, _ = h.do(t, http.MethodGet, "/npm/a", nil)
	for o, want := range map[gateway.Outcome]float64{gateway.OutcomeForwarded: 1, gateway.OutcomeNoIdentity: 2} {
		if got := count(t, h.reg, "npm", o); got != want {
			t.Errorf("%s = %v, want %v", o, got, want)
		}
	}
	// Labels stay a closed set: no project names (ARCH-OBS-2).
	mfs, err := h.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if strings.Contains(l.GetValue(), "app") {
					t.Errorf("%s has label %s=%q", mf.GetName(), l.GetName(), l.GetValue())
				}
			}
		}
	}
}

// count returns the gateway request counter for ecosystem and outcome.
func count(t *testing.T, reg *prometheus.Registry, eco string, o gateway.Outcome) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "airlock_edge_gateway_requests_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["ecosystem"] == eco && labels["outcome"] == string(o) {
				return m.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("no series ecosystem=%q outcome=%q", eco, o)
	return 0
}

// registered is a ProjectCheck that refuses every project but its own.
type registered map[string]bool

func (r registered) Unregistered(project string) bool { return !r[project] }

func TestUnregisteredProjectIsRefused(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(o *gateway.Options) {
		o.Projects = registered{"team-a/api": true}
		o.AllowAnonymous = true
	})
	if resp, _ := h.do(t, http.MethodGet, "/npm/left-pad", basic("team-a/api~b1")); resp.StatusCode != 200 {
		t.Errorf("registered project: status %d, want 200", resp.StatusCode)
	}
	resp, body := h.do(t, http.MethodGet, "/pypi/simple/six/", basic("team-a/apu~b1"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("typo: status %d, want 403", resp.StatusCode)
	}
	checkContains(t, body, []string{`project "team-a/apu" is not registered`, "airlockctl project create team-a/apu", "request req-", helpURL})
	if len(h.engine.requests()) != 1 {
		t.Errorf("the refused request reached the engine")
	}
	if recs := h.log.recs; recs[1].Outcome != gateway.OutcomeUnregistered || recs[1].Project != "team-a/apu" || recs[1].Status != 403 {
		t.Errorf("refusal record %+v", recs[1])
	}
	// npm shows the JSON error field of a 403, as for other refusals.
	_, npm := h.do(t, http.MethodGet, "/npm/left-pad", auth("Bearer typo/api"))
	checkContains(t, npm, []string{`"error":"airlock: project \"typo/api\" is not registered`})
	// Anonymous requests have no project to check.
	if resp, _ := h.do(t, http.MethodGet, "/npm/left-pad", nil); resp.StatusCode != 200 {
		t.Errorf("anonymous: status %d, want 200", resp.StatusCode)
	}
}

type buildCalls struct{ who []string }

func (b *buildCalls) ServeBuild(w http.ResponseWriter, _ *http.Request, who identity.Identity, _ string) {
	b.who = append(b.who, who.String())
	w.WriteHeader(http.StatusAccepted)
}

type unregistered string

func (u unregistered) Unregistered(p string) bool { return p == string(u) }

// TestBuildEndpoints: /airlock/v1/ is answered by the build handler, for
// an identity that names a build, and never reaches the engine.
func TestBuildEndpoints(t *testing.T) {
	t.Parallel()
	calls := &buildCalls{}
	h := newHarness(t, func(o *gateway.Options) { o.Builds = calls; o.Projects = unregistered("team-x/new") })
	for _, tc := range []struct {
		header http.Header
		code   int
		want   string
	}{
		{auth("Bearer team-a/api~b1"), http.StatusAccepted, ""},
		{nil, http.StatusUnauthorized, "does not say which project"},
		{auth("Bearer team-a/api"), http.StatusUnauthorized, "names no build"},
		{auth("Bearer team-x/new~b1"), http.StatusForbidden, "not registered"},
	} {
		res, body := h.do(t, http.MethodPut, "/airlock/v1/build", tc.header)
		if res.StatusCode != tc.code || !strings.Contains(body, tc.want) {
			t.Errorf("%v: %d %q, want %d with %q", tc.header, res.StatusCode, body, tc.code, tc.want)
		}
	}
	if len(calls.who) != 1 || calls.who[0] != "team-a/api~b1" {
		t.Errorf("build handler got %v", calls.who)
	}
	if n := len(h.engine.requests()); n != 0 {
		t.Errorf("%d requests reached the engine", n)
	}
	// Without a handler, the prefix is just outside the allowlist.
	plain := newHarness(t, nil)
	if res, _ := plain.do(t, http.MethodPut, "/airlock/v1/build", auth("Bearer team-a/api~b1")); res.StatusCode != http.StatusNotFound {
		t.Errorf("no build handler: %d, want 404", res.StatusCode)
	}
}
