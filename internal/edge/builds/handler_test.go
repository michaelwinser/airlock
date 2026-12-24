package builds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id/idtest"
	"github.com/michaelwinser/airlock/internal/shared/identity"
)

var t0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func handler() (*Handler, *[]gen.UsageEvent) {
	var shipped []gen.UsageEvent
	return New(Options{
		Ship: func(e gen.UsageEvent) { shipped = append(shipped, e) }, Clock: clocktest.New(t0), IDs: &idtest.Sequence{Prefix: "ev"},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: prometheus.NewRegistry(),
	}), &shipped
}

var b1 = identity.Identity{Project: "team-a/api", Build: "b1"}

func put(h *Handler, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPut, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeBuild(w, r, b1, "req-1")
	return w
}

func TestMetadata(t *testing.T) {
	t.Parallel()
	h, shipped := handler()
	w := put(h, PathMetadata, `{"commit":"abc123","branch":"main","pipeline_url":"https://ci.example/run/7","started_at":"2026-12-24T11:00:00+01:00"}`)
	if w.Code != http.StatusAccepted || len(*shipped) != 1 {
		t.Fatalf("%d %s, %d events", w.Code, w.Body, len(*shipped))
	}
	e := (*shipped)[0]
	if e.Type != TypeMetadata || *e.Identity != "team-a/api~b1" || *e.Commit != "abc123" || *e.Branch != "main" ||
		*e.PipelineUrl != "https://ci.example/run/7" || !e.StartedAt.Equal(t0.Add(-2*time.Hour)) || e.FinishedAt != nil ||
		e.Kind != "other" || e.Cache != "unknown" || e.Status != 200 || !e.At.Equal(t0) {
		t.Errorf("event %+v", e)
	}
	for body, want := range map[string]string{
		`{"commit":"a","color":"red"}`:                                               "unknown field",
		`{"pipeline_url":"file:///etc/passwd"}`:                                      "http or https",
		`{"pipeline_url":"https://u:p@ci.example"}`:                                  "without credentials",
		`{"started_at":"2026-12-24T12:00:00Z","finished_at":"2026-12-24T11:00:00Z"}`: "before started_at",
		`{"commit":"` + strings.Repeat("x", 3000) + `"}`:                             "longer than",
	} {
		if w := put(h, PathMetadata, body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || !strings.Contains(w.Body.String(), "request req-1") {
			t.Errorf("%.60s: %d %s, want 400 with %q", body, w.Code, w.Body, want)
		}
	}
	if len(*shipped) != 1 {
		t.Errorf("refused metadata was shipped: %d events", len(*shipped))
	}
}

func TestDeclared(t *testing.T) {
	t.Parallel()
	h, shipped := handler()
	lock, err := os.ReadFile(filepath.Join("testdata", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	w := put(h, PathDeclared+"?file=package-lock.json", string(lock))
	var res DeclaredResult
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &res) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if res.Components != 2 || res.Parts != 1 || res.Ecosystem != "npm" || len(res.SHA256) != 64 || len(*shipped) != 1 {
		t.Errorf("result %+v, %d events", res, len(*shipped))
	}
	e := (*shipped)[0]
	if e.Type != TypeDeclared || *e.File != "package-lock.json" || *e.FileSha256 != res.SHA256 || *e.Part != 1 || *e.Parts != 1 ||
		len(*e.Components) != 2 || (*e.Components)[1].Purl != "pkg:npm/left-pad" || e.Bytes != int64(len(lock)) || e.Ecosystem != "npm" {
		t.Errorf("event %+v", e)
	}
}

func TestDeclaredParts(t *testing.T) {
	t.Parallel()
	h, shipped := handler()
	var lines []string
	for i := range 1201 {
		lines = append(lines, fmt.Sprintf("pkg%d==1.0.%d", i, i))
	}
	w := put(h, PathDeclared+"?file=requirements.txt", strings.Join(lines, "\n"))
	if w.Code != http.StatusAccepted || len(*shipped) != 3 {
		t.Fatalf("%d %s, %d events", w.Code, w.Body, len(*shipped))
	}
	total := 0
	for i, e := range *shipped {
		if *e.Part != i+1 || *e.Parts != 3 {
			t.Errorf("event %d: part %d of %d", i, *e.Part, *e.Parts)
		}
		total += len(*e.Components)
	}
	if total != 1201 || len(*(*shipped)[0].Components) != PartSize {
		t.Errorf("%d components shipped", total)
	}
}

func TestDeclaredRefusals(t *testing.T) {
	t.Parallel()
	h, shipped := handler()
	for path, want := range map[string]struct {
		code int
		body string
		msg  string
	}{
		PathDeclared:                        {400, "x", "?file="},
		PathDeclared + "?file=a/b.lock":     {400, "x", "no directory"},
		PathDeclared + "?file=package.json": {400, `{"dependencies":{"a":"^1"}}`, "upload its lockfile"},
		PathDeclared + "?file=Cargo.lock":   {413, strings.Repeat("#", MaxFileBytes+1), "larger than 10 MiB"},
		Prefix + "builds":                   {404, "", "no such build endpoint"},
	} {
		if w := put(h, path, want.body); w.Code != want.code || !strings.Contains(w.Body.String(), want.msg) {
			t.Errorf("%s: %d %.200s, want %d with %q", path, w.Code, w.Body, want.code, want.msg)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, PathMetadata, nil)
	w := httptest.NewRecorder()
	h.ServeBuild(w, r, b1, "req-2")
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "PUT" {
		t.Errorf("GET: %d %v", w.Code, w.Header())
	}
	if len(*shipped) != 0 {
		t.Errorf("%d events shipped for refusals", len(*shipped))
	}
}
