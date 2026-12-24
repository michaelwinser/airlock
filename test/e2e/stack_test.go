//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Helpers for reaching the stack: compose, the edge, its request log and
// the engine's counters.

func mode() string { return envOr("E2E_UPSTREAM", "fixtures") }

func edgeURL() string { return "https://localhost:" + envOr("AIRLOCK_PORT", "8443") }

func engineURL() string { return "http://127.0.0.1:" + envOr("AIRLOCK_ENGINE_PORT", "8080") }

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func compose(args ...string) []string {
	base := []string{"compose", "-f", "../../deploy/compose/compose.yaml"}
	if mode() == "fixtures" {
		base = append(base, "-f", "../../deploy/compose/compose.fixtures.yaml")
	}
	return append(base, args...)
}

// docker runs docker with args and returns stdout and stderr.
func docker(t *testing.T, timeout time.Duration, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return dockerCtx(t.Context(), timeout, args...)
}

// dockerCtx is docker for cleanups, which run after t.Context is done.
func dockerCtx(parent context.Context, timeout time.Duration, args ...string) (stdout, stderr string, err error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	return o.String(), e.String(), err
}

// record is the part of an edge request record the tests check.
type record struct {
	RequestID string `json:"request_id"`
	Project   string `json:"project"`
	Build     string `json:"build"`
	Anonymous bool   `json:"anonymous"`
	Ecosystem string `json:"ecosystem"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	PURL      string `json:"purl"`
	Version   string `json:"version"`
	Status    int    `json:"status"`
	Outcome   string `json:"outcome"`
}

// requestLog returns every record in the edge's request log.
func requestLog(t *testing.T) []record {
	t.Helper()
	out, errOut, err := docker(t, time.Minute, compose("exec", "-T", "edge", "cat", "/var/log/airlock/requests.jsonl")...)
	if err != nil {
		t.Fatalf("read edge request log: %v\n%s", err, errOut)
	}
	var recs []record
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("request log line %q: %v", line, err)
		}
		recs = append(recs, r)
	}
	return recs
}

// since returns the records written after the first n.
func since(t *testing.T, n int) []record {
	t.Helper()
	return requestLog(t)[n:]
}

// edgeClient trusts the development CA, as a configured host client would.
func edgeClient(t *testing.T) *http.Client {
	t.Helper()
	ca, err := os.ReadFile("../../deploy/compose/.certs/ca.crt")
	if err != nil {
		t.Fatalf("read development CA (run make up): %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}}
}

func get(t *testing.T, c *http.Client, url, authz string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return resp
}

type counts struct{ hits, misses float64 }

var sample = regexp.MustCompile(`^(proxy_cache_(?:hits|misses)_total)\{([^}]*)\}\s+(\S+)$`)

// artifactCounts reads the engine's artifact cache counters for one of its
// ecosystem labels.
func artifactCounts(t *testing.T, ecosystem string) counts {
	t.Helper()
	resp := get(t, &http.Client{Timeout: 10 * time.Second}, engineURL()+"/metrics", "")
	defer func() { _ = resp.Body.Close() }() // Read-only; a close error changes nothing.
	var c counts
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	for line := range strings.SplitSeq(buf.String(), "\n") {
		m := sample.FindStringSubmatch(line)
		if m == nil || !strings.Contains(","+m[2]+",", `,ecosystem="`+ecosystem+`",`) || !strings.Contains(m[2], `kind="artifact"`) {
			continue
		}
		var v float64
		if err := json.Unmarshal([]byte(m[3]), &v); err != nil {
			t.Fatalf("parse %q: %v", line, err)
		}
		if m[1] == "proxy_cache_hits_total" {
			c.hits += v
		} else {
			c.misses += v
		}
	}
	return c
}
