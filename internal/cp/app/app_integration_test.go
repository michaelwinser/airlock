//go:build integration

package app_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/app"
	"github.com/michaelwinser/airlock/internal/cp/cpconfig"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/secret"
	"github.com/michaelwinser/airlock/test/devcert"
)

const token = "0123456789abcdef0123456789abcdef"

// TestRun starts airlock-cp on an empty database: it migrates, serves
// status, health and metrics, and shuts down when its context ends.
func TestRun(t *testing.T) {
	_, dbURL := pgtest.Empty(t)
	cfg := cpconfig.Default()
	cfg.Vuln.Enabled = false // No network in tests (ARCH-TEST-2).
	cfg.Upstream.Enabled = false

	cfg.Listen = "127.0.0.1:0"
	cfg.TLS.Disabled = true
	cfg.Database.URL = dbURL
	cfg.Auth.AdminToken = secret.New(token)
	keyDir := t.TempDir()
	if _, err := devcert.EnsureSigningKey(keyDir); err != nil {
		t.Fatal(err)
	}
	cfg.Snapshot.SigningKeyFile = filepath.Join(keyDir, devcert.SigningKeyFile)

	ctx, cancel := context.WithCancel(t.Context())
	addr := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, app.Options{
			Config: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: clock.Real{},
			Ready: func(a net.Addr) { addr <- a },
		})
	}()
	var base string
	select {
	case a := <-addr:
		base = "http://" + a.String()
	case err := <-done:
		t.Fatalf("Run returned early: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("airlock-cp did not start")
	}

	c := &http.Client{Timeout: 5 * time.Second}
	get := func(path, authz string) (int, []byte) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close() //nolint:errcheck // Test: the body is fully read.
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}
	for path, want := range map[string]int{"/healthz": 200, "/readyz": 200, "/metrics": 200, "/v1/status": 401} {
		if code, _ := get(path, ""); code != want {
			t.Errorf("GET %s: %d, want %d", path, code, want)
		}
	}
	_, body := get("/v1/status", "Bearer "+token)
	var st gen.Status
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	if !st.Database.Ok || st.Database.SchemaVersion < 1 {
		t.Errorf("status %+v, want the database up and migrated", st)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("airlock-cp did not stop")
	}
}
