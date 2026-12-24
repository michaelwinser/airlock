package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// fakeLedger records what it is given and rejects events whose version
// is "bad". Its reads return uses and build, and record their arguments.
type fakeLedger struct {
	mu       sync.Mutex
	edge     string
	events   []ledger.Event
	declared []ledger.DeclaredPart

	uses      []ledger.Use
	build     ledger.BuildUsage
	anomalies []ledger.Anomaly
	asked     []string
}

func (f *fakeLedger) Anomalies(_ context.Context, projectID string, p ledger.Page) ([]ledger.Anomaly, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, "anomalies "+projectID+" "+p.Cursor)
	return f.anomalies, "", nil
}

func (f *fakeLedger) PackageUsers(_ context.Context, pkg, version string, p ledger.Page) ([]ledger.Use, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, "users "+pkg+" "+version+" "+p.Cursor)
	return f.uses, "next-users", nil
}

func (f *fakeLedger) ProjectUsage(_ context.Context, projectID string, _ ledger.Page) ([]ledger.Use, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, "usage "+projectID)
	return f.uses, "", nil
}

func (f *fakeLedger) Builds(_ context.Context, projectID string, _ ledger.Page) ([]ledger.BuildUsage, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, "builds "+projectID)
	return []ledger.BuildUsage{f.build}, "", nil
}

func (f *fakeLedger) Build(_ context.Context, buildID string) (ledger.BuildUsage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, "build "+buildID)
	return f.build, nil
}

func (f *fakeLedger) Declare(_ context.Context, parts []ledger.DeclaredPart) (ledger.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.declared = append(f.declared, parts...)
	return ledger.Result{Accepted: len(parts)}, nil
}

func (f *fakeLedger) ProjectComponents(_ context.Context, projectID string, since, until time.Time) ([]ledger.Component, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, "components "+projectID+" "+since.Format(time.DateOnly)+" "+until.Format(time.DateOnly))
	return f.build.Components, nil
}

func (f *fakeLedger) Ingest(_ context.Context, edgeID string, events []ledger.Event) (ledger.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.edge = edgeID
	var res ledger.Result
	for _, e := range events {
		if e.Version == "bad" {
			res.Rejected = append(res.Rejected, ledger.Rejection{ID: e.ID, Reason: "bad version"})
			continue
		}
		f.events = append(f.events, e)
		res.Accepted++
	}
	return res, nil
}

const event = `{"id":"01JFAKE0000000000000000001","type":"usage.artifact","at":"2026-12-23T12:00:00Z",
	"identity":"team-a/api~b1","ecosystem":"npm","kind":"artifact","purl":"pkg:npm/lodash","version":"4.17.21",
	"filename":"lodash-4.17.21.tgz","status":200,"cache":"miss","bytes":1000,"duration_ms":12,
	"source_ip":"::ffff:10.0.0.7","user_agent":"npm/10","request_id":"r1","added_in_a_later_edge":true}`

func TestIngestEvents(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	e, _ := ids.CreateEdge(t.Context(), "admin", "edge-us-1")
	tok, _ := ids.IssueEdgeToken(t.Context(), "admin", "edge-us-1")
	led := &fakeLedger{}
	reg := prometheus.NewRegistry()
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 5}, Identity: ids, Ledger: led,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: reg,
	})
	post := func(bearer, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/dataplane/events", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	edgeToken := tok.Secret.Reveal()

	badVersion := strings.Replace(strings.Replace(event, `"4.17.21"`, `"bad"`, 1), "0001", "0002", 1)
	otherType := strings.Replace(strings.Replace(event, "usage.artifact", "usage.new", 1), "0001", "0003", 1)
	badIP := strings.Replace(strings.Replace(event, "::ffff:10.0.0.7", "nope", 1), "0001", "0004", 1)
	body := `{"schema":"airlock.events/v1","batch_id":"b","events":[` + strings.Join([]string{event, badVersion, otherType, badIP}, ",") + `]}`
	got := decode[gen.IngestResult](t, post(edgeToken, body), 200)
	want := gen.IngestResult{Accepted: 1, Duplicates: 0, Rejected: []gen.Rejection{
		{Id: "01JFAKE0000000000000000003", Reason: `type "usage.new" is not supported`},
		{Id: "01JFAKE0000000000000000004", Reason: "source_ip is not an IP address"},
		{Id: "01JFAKE0000000000000000002", Reason: "bad version"},
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("result (-want +got):\n%s", diff)
	}
	if led.edge != e.ID || len(led.events) != 1 || led.events[0].SourceIP.String() != "10.0.0.7" ||
		led.events[0].Identity != "team-a/api~b1" || led.events[0].Package != "pkg:npm/lodash" {
		t.Errorf("ledger got edge %q events %+v", led.edge, led.events)
	}
	if a, r := counter(t, reg, "airlock_cp_events_total", "accepted"), counter(t, reg, "airlock_cp_events_total", "rejected"); a != 1 || r != 3 {
		t.Errorf("events metric accepted=%v rejected=%v, want 1 and 3", a, r)
	}

	for name, tc := range map[string]struct {
		bearer, body string
		status       int
		slug         string
	}{
		"admin token":   {token, body, 403, "forbidden"},
		"unknown token": {"alk_edge_nope", body, 401, "unauthorized"},
		"other schema":  {edgeToken, `{"schema":"airlock.events/v2","batch_id":"b","events":[]}`, 400, "bad-request"},
		"too many":      {edgeToken, `{"schema":"airlock.events/v1","batch_id":"b","events":[` + strings.TrimSuffix(strings.Repeat(`{"id":"x","type":"t","at":"2026-12-23T12:00:00Z","ecosystem":"e","kind":"k","status":1,"cache":"c","bytes":0,"duration_ms":0},`, ledger.MaxBatch+1), ",") + `]}`, 400, "bad-request"},
		"not JSON":      {edgeToken, `{`, 400, "bad-request"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			prob := decode[gen.Problem](t, post(tc.bearer, tc.body), tc.status)
			if prob.Type != api.ProblemBase+tc.slug {
				t.Errorf("problem %s %s, want %s", prob.Type, deref(prob.Detail), tc.slug)
			}
		})
	}

	// An edge token works only for the data plane.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/projects", nil)
	req.Header.Set("Authorization", "Bearer "+edgeToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if prob := decode[gen.Problem](t, w, 403); prob.Type != api.ProblemBase+"forbidden" {
		t.Errorf("edge token on /v1/projects: %s", prob.Type)
	}
}

// counter returns the value of a counter with the given result label.
func counter(t *testing.T, reg *prometheus.Registry, name, result string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" && l.GetValue() == result {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

type fakeCatalog struct {
	mu        sync.Mutex
	seen      []catalog.Seen
	published map[string]time.Time // by versioned package URL
}

func (f *fakeCatalog) VersionsOf(_ context.Context, pkg, version string) ([]catalog.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	at, ok := f.published[pkg+"@"+version]
	if !ok {
		return nil, nil
	}
	return []catalog.Version{{ID: 1, VersionKey: catalog.VersionKey{Package: pkg, Version: version}, PublishedAt: at}}, nil
}

func (f *fakeCatalog) Record(_ context.Context, seen []catalog.Seen) (map[catalog.VersionKey]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[catalog.VersionKey]int64{}
	for _, v := range seen {
		f.seen = append(f.seen, v)
		out[catalog.VersionKey{Package: v.Package, Version: v.Version}] = int64(len(f.seen))
	}
	return out, nil
}

// TestAdmissionNotices: an admission.notice puts its version in the
// catalog, not in the ledger.
func TestAdmissionNotices(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	_, _ = ids.CreateEdge(t.Context(), "admin", "edge-us-1")
	tok, _ := ids.IssueEdgeToken(t.Context(), "admin", "edge-us-1")
	led, cat := &fakeLedger{}, &fakeCatalog{}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 5}, Identity: ids, Ledger: led, Catalog: cat,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	notice := `{"id":"01JFAKE0000000000000000011","type":"admission.notice","at":"2026-12-23T12:00:00Z","ecosystem":"cargo","kind":"artifact",
		"purl":"pkg:cargo/evil","version":"1.0.0","filename":"evil-1.0.0.crate","status":403,"cache":"miss","bytes":10,"duration_ms":0}`
	wrong := strings.Replace(strings.Replace(notice, `"pkg:cargo/evil"`, `"pkg:npm/evil"`, 1), "0011", "0012", 1)
	body := `{"schema":"airlock.events/v1","batch_id":"b","events":[` + notice + "," + wrong + "," + event + `]}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/dataplane/events", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok.Secret.Reveal())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	got := decode[gen.IngestResult](t, w, 200)
	if got.Accepted != 2 || len(got.Rejected) != 1 || got.Rejected[0].Id != "01JFAKE0000000000000000012" {
		t.Errorf("result %+v", got)
	}
	if len(cat.seen) != 1 || cat.seen[0] != (catalog.Seen{Ecosystem: "cargo", Package: "pkg:cargo/evil", Version: "1.0.0", Filename: "evil-1.0.0.crate", At: t0Notice}) {
		t.Errorf("catalog got %+v", cat.seen)
	}
	if len(led.events) != 1 || led.events[0].Package != "pkg:npm/lodash" {
		t.Errorf("ledger got %+v; want only the usage event", led.events)
	}
}

var t0Notice = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// TestBuildEvents: build.metadata sets the build's metadata and
// build.declared goes to the ledger's Declare, not its usage (ADR-0016).
func TestBuildEvents(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	_, _ = ids.CreateEdge(t.Context(), "admin", "edge-us-1")
	tok, _ := ids.IssueEdgeToken(t.Context(), "admin", "edge-us-1")
	led := &fakeLedger{}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 5}, Identity: ids, Ledger: led,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	const common = `"at":"2026-12-23T12:00:00Z","ecosystem":"airlock","kind":"other","status":200,"cache":"unknown","bytes":0,"duration_ms":0`
	meta := `{"id":"01JFAKE0000000000000000021","type":"build.metadata",` + common + `,"identity":"team-a/api~b1","commit":"abc","branch":"main"}`
	noBuild := `{"id":"01JFAKE0000000000000000022","type":"build.metadata",` + common + `,"identity":"team-a/api","commit":"abc"}`
	decl := `{"id":"01JFAKE0000000000000000023","type":"build.declared",` + strings.Replace(common, `"airlock"`, `"npm"`, 1) +
		`,"identity":"team-a/api~b1","file":"package-lock.json","file_sha256":"` + strings.Repeat("ab", 32) +
		`","part":1,"parts":1,"components":[{"purl":"pkg:npm/lodash","version":"4.17.21","scope":"runtime"}]}`
	body := `{"schema":"airlock.events/v1","batch_id":"b","events":[` + meta + "," + noBuild + "," + decl + `]}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/dataplane/events", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok.Secret.Reveal())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	got := decode[gen.IngestResult](t, w, 200)
	if got.Accepted != 2 || len(got.Rejected) != 1 || got.Rejected[0].Id != "01JFAKE0000000000000000022" {
		t.Errorf("result %+v", got)
	}
	b, err := ids.BuildByName(t.Context(), shared.Identity{Project: "team-a/api", Build: "b1"})
	if err != nil || b.Metadata.Commit != "abc" || b.Metadata.Branch != "main" {
		t.Errorf("build %+v, %v", b, err)
	}
	if len(led.declared) != 1 || len(led.declared[0].Components) != 1 || led.declared[0].Components[0].Scope != "runtime" ||
		led.declared[0].Parts != 1 || len(led.events) != 0 {
		t.Errorf("ledger got declared %+v, events %+v", led.declared, led.events)
	}
}

type fakeScans struct {
	mu   sync.Mutex
	got  []policy.ScanVerdict
	seen map[string]bool
}

func (f *fakeScans) RecordScanVerdicts(_ context.Context, vs []policy.ScanVerdict) (int, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, v := range vs {
		if f.seen[v.ID] {
			continue
		}
		if f.seen == nil {
			f.seen = map[string]bool{}
		}
		f.seen[v.ID] = true
		f.got = append(f.got, v)
		n++
	}
	return n, len(vs) - n, nil
}

func (f *fakeScans) ScanVerdicts(context.Context, string) ([]policy.ScanVerdict, error) {
	return nil, nil
}

// TestScanVerdictEvents: scan.verdict events are recorded as the sending
// edge's evidence; malformed ones are rejected per event.
func TestScanVerdictEvents(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	edge, _ := ids.CreateEdge(t.Context(), "admin", "edge-us-1")
	tok, _ := ids.IssueEdgeToken(t.Context(), "admin", "edge-us-1")
	scans := &fakeScans{}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 5}, Identity: ids, Ledger: &fakeLedger{}, Scans: scans,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	const common = `"type":"scan.verdict","at":"2026-12-23T12:00:00Z","ecosystem":"npm","kind":"artifact","purl":"pkg:npm/mal","version":"1.0.0",` +
		`"filename":"mal-1.0.0.tgz","status":403,"cache":"miss","bytes":10,"duration_ms":40,"scanner":"clamav"`
	fail := `{"id":"01JFAKE0000000000000000031",` + common + `,"outcome":"fail","reason":"Eicar FOUND","findings":[{"severity":"critical","title":"Eicar"}]}`
	badOutcome := `{"id":"01JFAKE0000000000000000032",` + common + `,"outcome":"maybe"}`
	noScanner := `{"id":"01JFAKE0000000000000000033",` + strings.Replace(common, `,"scanner":"clamav"`, "", 1) + `,"outcome":"pass"}`
	body := `{"schema":"airlock.events/v1","batch_id":"b","events":[` + fail + "," + badOutcome + "," + noScanner + "," + fail + `]}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/dataplane/events", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok.Secret.Reveal())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	got := decode[gen.IngestResult](t, w, 200)
	if got.Accepted != 1 || got.Duplicates != 1 || len(got.Rejected) != 2 {
		t.Errorf("result %+v", got)
	}
	if len(scans.got) != 1 {
		t.Fatalf("recorded %+v", scans.got)
	}
	v := scans.got[0]
	if v.PURL != "pkg:npm/mal@1.0.0" || v.Scanner != "clamav" || v.Outcome != policy.ScanFail || v.Reason != "Eicar FOUND" ||
		v.EdgeID != edge.ID || len(v.Findings) != 1 || v.Findings[0].Title != "Eicar" || v.Filename != "mal-1.0.0.tgz" {
		t.Errorf("verdict %+v (edge %s)", v, edge.ID)
	}
}
