package admission

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// TestRescanner: a request for a scanner the edge has is served from the
// engine to the scanner at a link of the edge's own, once; the verdict is
// shipped; the link dies with the scan. Requests for other scanners, for
// paths that are not package paths, or for what the engine does not serve
// are skipped.
func TestRescanner(t *testing.T) {
	t.Parallel()
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/x/-/x-1.0.0.tgz" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "artifact bytes")
	}))
	t.Cleanup(engine.Close)
	var rs *Rescanner
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rs.ServeHTTP(w, r) }))
	t.Cleanup(edge.Close)
	var mu sync.Mutex
	var asked []rescanRequest
	var fetched []string
	scanner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rescanRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp, err := http.Get(req.FetchURL) //nolint:noctx // A test's scanner.
		body := ""
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			body = string(b)
		}
		mu.Lock()
		asked, fetched = append(asked, req), append(fetched, body)
		mu.Unlock()
		_, _ = io.WriteString(w, `{"allowed":false,"reason":"bad bytes"}`)
	}))
	t.Cleanup(scanner.Close)
	got := make(chan ScanVerdict, 10)
	eng, _ := url.Parse(engine.URL)
	rs = NewRescanner(RescanOptions{
		Scanners: []Scanner{{Name: "clamav", URL: scanner.URL, Timeout: 5 * time.Second, Ecosystems: []string{"npm"}}},
		HTTP:     http.DefaultClient, Engine: eng, EngineHTTP: http.DefaultClient, LinkBase: edge.URL, Dir: t.TempDir(), MaxBytes: 1 << 20,
		Verdicts: func(vs []ScanVerdict) {
			for _, v := range vs {
				got <- v
			}
		},
		Clock: clock.Real{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	go rs.Run(t.Context())
	since := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	scans := &snapshot.Scans{Requested: []snapshot.ScanRequest{
		{PURL: "pkg:npm/gone@1.0.0", Scanner: "clamav", Filename: "gone-1.0.0.tgz", Path: "/npm/gone/-/gone-1.0.0.tgz", Since: since},
		{PURL: "pkg:npm/x@1.0.0", Scanner: "other", Filename: "x-1.0.0.tgz", Path: "/npm/x/-/x-1.0.0.tgz", Since: since},
		{PURL: "pkg:npm/x@1.0.0", Scanner: "clamav", Filename: "x-1.0.0.tgz", Path: "/../etc/passwd", Since: since.Add(time.Second)},
		{PURL: "pkg:cargo/x@1.0.0", Scanner: "clamav", Filename: "x.crate", Path: "/cargo/x", Since: since},
		{PURL: "pkg:npm/x@1.0.0", Scanner: "clamav", Filename: "x-1.0.0.tgz", Path: "/npm/x/-/x-1.0.0.tgz", Since: since},
	}}
	rs.Request(scans)
	rs.Request(scans) // Again, as the next snapshot would: nothing new.
	select {
	case v := <-got:
		if v.Scanner != "clamav" || v.Outcome != ScanFail || v.Reason != "bad bytes" || v.Package != "pkg:npm/x" || v.Version != "1.0.0" ||
			v.Filename != "x-1.0.0.tgz" || v.Size != int64(len("artifact bytes")) {
			t.Errorf("verdict %+v", v)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no verdict")
	}
	select {
	case v := <-got:
		t.Errorf("a second verdict: %+v", v)
	case <-time.After(300 * time.Millisecond):
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 || asked[0].PURL != "pkg:npm/x@1.0.0" || asked[0].Name != "x" || asked[0].Ecosystem != "npm" || fetched[0] != "artifact bytes" {
		t.Fatalf("scanner asked %+v, fetched %q", asked, fetched)
	}
	resp, err := http.Get(asked[0].FetchURL) //nolint:noctx // A test.
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("the link outlived its scan: %v %v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()
}

// TestRescannerRetriesErrors: a request whose scan erred is tried again
// once RetryEvery has passed, not before.
func TestRescannerRetriesErrors(t *testing.T) {
	t.Parallel()
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "bytes") }))
	t.Cleanup(engine.Close)
	scanner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	t.Cleanup(scanner.Close)
	clk := clocktest.New(time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	got := make(chan ScanVerdict, 10)
	eng, _ := url.Parse(engine.URL)
	rs := NewRescanner(RescanOptions{
		Scanners: []Scanner{{Name: "clamav", URL: scanner.URL, Timeout: 5 * time.Second}},
		HTTP:     http.DefaultClient, Engine: eng, EngineHTTP: http.DefaultClient, LinkBase: "http://edge", Dir: t.TempDir(), MaxBytes: 1 << 20,
		Verdicts: func(vs []ScanVerdict) { got <- vs[0] },
		Clock:    clk, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	go rs.Run(t.Context())
	scans := &snapshot.Scans{Requested: []snapshot.ScanRequest{{PURL: "pkg:npm/x@1.0.0", Scanner: "clamav", Filename: "x-1.0.0.tgz", Path: "/npm/x/-/x-1.0.0.tgz"}}}
	wait := func(what string) {
		t.Helper()
		select {
		case v := <-got:
			if v.Outcome != ScanError {
				t.Errorf("%s: %+v", what, v)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no verdict", what)
		}
	}
	rs.Request(scans)
	wait("first scan")
	waitUntil(t, func() bool {
		rs.mu.Lock()
		defer rs.mu.Unlock()
		return !rs.retry[requestKey(scans.Requested[0])].IsZero()
	})
	rs.Request(scans)
	select {
	case v := <-got:
		t.Fatalf("retried at once: %+v", v)
	case <-time.After(200 * time.Millisecond):
	}
	clk.Advance(RetryEvery)
	rs.Request(scans)
	wait("retry")
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
	}
}
