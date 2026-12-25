package admission

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
)

// TestScanners: once admission admits a version, every scanner for its
// ecosystem gets the engine's request as sent; any refusing, failing or
// timing out refuses the artifact with a reason and a next step, and
// every verdict is passed on as evidence (DESIGN §7.6).
func TestScanners(t *testing.T) {
	t.Parallel()
	rec := &recorder{}
	scanner := func(answer string, status int, delay time.Duration) *httptest.Server {
		return fakeScanner(t, rec, answer, status, delay)
	}
	pass := scanner(`{"allowed":true}`, 200, 0)
	refuse := scanner(`{"allowed":false,"reason":"Eicar-Test-Signature FOUND","findings":[{"severity":"critical","title":"Eicar-Test-Signature"}]}`, 200, 0)
	broken := scanner(`oops`, 200, 0)
	down := scanner(``, 503, 0)
	slow := scanner(`{"allowed":true}`, 200, 5*time.Second)

	run := func(scanners []Scanner, purl, eco string) (Verdict, []ScanVerdict) {
		return askScanned(t, scanners, purl, eco)
	}
	sc := func(name string, s *httptest.Server) Scanner {
		return Scanner{Name: name, URL: s.URL, Token: "s3cr3t", Timeout: 200 * time.Millisecond}
	}

	v, got := run([]Scanner{sc("a", pass), sc("b", pass)}, "pkg:npm/left-pad@1.0.0", "npm")
	if !v.Allowed || len(got) != 2 || got[0].Outcome != ScanPass || got[0].Scanner != "a" || got[0].Package != "pkg:npm/left-pad" || got[0].Version != "1.0.0" || got[0].Size != 3 {
		t.Errorf("all pass: %+v %+v", v, got)
	}
	if bodies := rec.all(); len(bodies) != 2 || !strings.HasPrefix(bodies[0], "Bearer s3cr3t {") || !strings.Contains(bodies[0], `"fetch_url":"http://engine:8080/_internal/scan-fetch?sig=1"`) {
		t.Errorf("scanner requests %q", bodies)
	}

	v, got = run([]Scanner{sc("a", pass), sc("clamav", refuse)}, "pkg:npm/left-pad@1.0.0", "npm")
	if v.Allowed || !strings.Contains(v.Reason, "scanner clamav refused pkg:npm/left-pad@1.0.0: Eicar-Test-Signature FOUND") ||
		!strings.Contains(v.Reason, "airlockctl why pkg:npm/left-pad@1.0.0") || len(got) != 2 || got[1].Outcome != ScanFail || len(got[1].Findings) != 1 {
		t.Errorf("one refuses: %+v %+v", v, got)
	}
	for name, s := range map[string]*httptest.Server{"broken": broken, "down": down, "slow": slow} {
		v, got = run([]Scanner{sc(name, s)}, "pkg:npm/left-pad@1.0.0", "npm")
		if v.Allowed || !strings.Contains(v.Reason, "fails closed") || len(got) != 1 || got[0].Outcome != ScanError || strings.Contains(v.Reason, "s3cr3t") {
			t.Errorf("%s: %+v %+v", name, v, got)
		}
	}
	// Not for this ecosystem; and nothing to scan when admission refuses.
	only := sc("pypi-only", refuse)
	only.Ecosystems = []string{"pypi"}
	if v, got = run([]Scanner{only}, "pkg:npm/left-pad@1.0.0", "npm"); !v.Allowed || len(got) != 0 {
		t.Errorf("other ecosystem: %+v %+v", v, got)
	}
	if v, got = run([]Scanner{sc("a", pass)}, "pkg:npm/evil@1.0.0", "npm"); v.Allowed || len(got) != 0 {
		t.Errorf("refused by policy, scanned anyway: %+v %+v", v, got)
	}
}

// recorder keeps what fake scanners were sent.
type recorder struct {
	mu     sync.Mutex
	bodies []string
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, s)
}

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.bodies...)
}

// fakeScanner answers every scan request with answer and status, after
// delay (or when the caller gives up).
func fakeScanner(t *testing.T, rec *recorder, answer string, status int, delay time.Duration) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rec.add(r.Header.Get("Authorization") + " " + string(b))
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
			}
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(s.Close)
	return s
}

// askScanned asks admission, with scanners, about purl, and returns its
// verdict and the scan verdicts it passed on.
func askScanned(t *testing.T, scanners []Scanner, purl, eco string) (Verdict, []ScanVerdict) {
	t.Helper()
	var got []ScanVerdict
	h, err := New(Options{
		State: &fake{st: state(t, "closed"), ok: true, fresh: true}, Token: "tok", StaleAfter: time.Minute, Clock: clocktest.New(time.Unix(0, 0)),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: prometheus.NewRegistry(), Scanners: scanners,
		Verdicts: func(vs []ScanVerdict) { got = append(got, vs...) },
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"purl": purl, "ecosystem": eco, "name": "x", "version": "1.0.0", "filename": "x-1.0.0.tgz", "size": 3, "fetch_url": "http://engine:8080/_internal/scan-fetch?sig=1"})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, Path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var v Verdict
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v, got
}
