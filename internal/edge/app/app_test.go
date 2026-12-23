package app_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/edge/app"
	"github.com/michaelwinser/airlock/internal/edge/edgeconfig"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/test/devcert"
)

// syncBuffer is a bytes.Buffer safe for the server and the test to share.
type syncBuffer struct {
	mu sync.Mutex // guards b
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type running struct {
	client        *http.Client
	public, admin string
	requests      *syncBuffer
	engine        *httptest.Server
	stop          func() error
}

func start(t *testing.T) *running {
	t.Helper()
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "engine:"+r.URL.Path)
	}))
	t.Cleanup(engine.Close)

	dir := t.TempDir()
	if _, err := devcert.Ensure(dir, []string{"127.0.0.1"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	cfg := edgeconfig.Default()
	cfg.Listen, cfg.AdminListen = "127.0.0.1:0", "127.0.0.1:0"
	cfg.TLS = edgeconfig.TLS{CertFile: filepath.Join(dir, devcert.CertFile), KeyFile: filepath.Join(dir, devcert.KeyFile)}
	cfg.Engine.URL = engine.URL
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	ca, err := os.ReadFile(filepath.Join(dir, devcert.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)

	r := &running{
		requests: &syncBuffer{}, engine: engine,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
	}
	ready := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, app.Options{
			Config: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Stdout: r.requests, Clock: clock.Real{},
			Ready: func(p, a net.Addr) { r.public, r.admin = p.String(), a.String(); close(ready) },
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("Run exited early: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("edge did not become ready")
	}
	r.stop = sync.OnceValue(func() error { cancel(); return <-done })
	t.Cleanup(func() { _ = r.stop() })
	return r
}

func (r *running) get(t *testing.T, url, authz string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }() // Read fully below.
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func TestServesPackageClientsOverTLS(t *testing.T) {
	t.Parallel()
	r := start(t)
	base := "https://" + r.public

	if code, body := r.get(t, base+"/pypi/simple/six/", ""); code != 401 || !strings.Contains(body, "airlockctl setup pypi") {
		t.Errorf("no identity: %d %q", code, body)
	}
	if code, body := r.get(t, base+"/pypi/simple/six/", "Bearer demo~1"); code != 200 || body != "engine:/pypi/simple/six/" {
		t.Errorf("with identity: %d %q", code, body)
	}

	var recs []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(r.requests.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("request log line %q: %v", line, err)
		}
		recs = append(recs, m)
	}
	if len(recs) != 2 || recs[0]["outcome"] != "no_identity" || recs[1]["project"] != "demo" || recs[1]["build"] != "1" {
		t.Errorf("request log %v", recs)
	}
}

func TestAdminEndpoints(t *testing.T) {
	t.Parallel()
	r := start(t)
	admin := "http://" + r.admin
	r.get(t, "https://"+r.public+"/gem/info/rake", "app")

	if code, _ := r.get(t, admin+"/healthz", ""); code != 200 {
		t.Errorf("/healthz %d", code)
	}
	if code, _ := r.get(t, admin+"/readyz", ""); code != 200 {
		t.Errorf("/readyz %d with the engine up", code)
	}
	code, body := r.get(t, admin+"/metrics", "")
	if code != 200 || !strings.Contains(body, `airlock_edge_gateway_requests_total{ecosystem="gem",outcome="forwarded"} 1`) {
		t.Errorf("/metrics %d missing the gateway counter:\n%s", code, body)
	}
	// The admin surface is not reachable through the package port.
	if code, _ := r.get(t, "https://"+r.public+"/metrics", "Bearer app"); code != 404 {
		t.Errorf("/metrics on the package port: %d, want 404", code)
	}

	r.engine.Close()
	if code, body := r.get(t, admin+"/readyz", ""); code != 503 || !strings.Contains(body, "engine") {
		t.Errorf("/readyz with the engine down: %d %q", code, body)
	}
}

func TestShutsDownCleanly(t *testing.T) {
	t.Parallel()
	r := start(t)
	if err := r.stop(); err != nil {
		t.Fatalf("Run returned %v on shutdown", err)
	}
}
