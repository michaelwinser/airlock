//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// installCase is one package to install through the engine with one client.
type installCase struct {
	client    string // compose service suffix and script name
	ecosystem string // value of the engine's normalized ecosystem metric label
	pkg       string
	version   string
	env       []string
}

var cases = map[string][]installCase{
	"fixtures": {
		{"npm", "npm", "airlock-fixture-hello", "1.1.0", nil},
		{"pypi", "pypi", "airlock-fixture-hello", "1.1.0", nil},
		{"golang", "golang", "fixtures.airlock.test/hello", "v1.1.0", []string{"GONOSUMDB=fixtures.airlock.test"}},
		{"cargo", "cargo", "airlock-fixture-hello", "1.1.0", nil},
		{"gem", "rubygems", "airlock-fixture-hello", "1.1.0", nil},
	},
	"public": {
		{"npm", "npm", "is-number", "7.0.0", nil},
		{"pypi", "pypi", "six", "1.17.0", nil},
		{"golang", "golang", "rsc.io/quote", "v1.5.2", nil},
		{"cargo", "cargo", "itoa", "1.0.11", nil},
		{"gem", "rubygems", "rainbow", "3.1.1", nil}, // Not a Ruby default gem, so Bundler downloads it.
	},
}

// TestInstallThroughEngine is M0's exit criterion: every day-one client
// installs through the engine, and a second install from an empty client
// cache is served from the engine's cache without fetching upstream.
func TestInstallThroughEngine(t *testing.T) {
	mode := envOr("E2E_UPSTREAM", "fixtures")
	engineURL := engineURL()
	tcs, ok := cases[mode]
	if !ok {
		t.Fatalf("E2E_UPSTREAM=%q: want fixtures or public", mode)
	}
	for _, tc := range tcs {
		t.Run(tc.client, func(t *testing.T) {
			t.Parallel()
			if got := install(t, mode, tc); got != tc.version {
				t.Fatalf("first install: got version %q, want %q", got, tc.version)
			}
			before := artifactCounts(t, engineURL, tc.ecosystem)
			if got := install(t, mode, tc); got != tc.version {
				t.Fatalf("second install: got version %q, want %q", got, tc.version)
			}
			after := artifactCounts(t, engineURL, tc.ecosystem)
			if after.hits <= before.hits {
				t.Errorf("second install: artifact cache hits %v -> %v, want an increase", before.hits, after.hits)
			}
			if after.misses != before.misses {
				t.Errorf("second install: artifact cache misses %v -> %v, want no upstream fetch", before.misses, after.misses)
			}
		})
	}
}

var installedLine = regexp.MustCompile(`(?m)^AIRLOCK_E2E_INSTALLED=(\S*)\s*$`)

// install runs the client's script in a fresh container and returns the
// version it reports.
func install(t *testing.T, mode string, tc installCase) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	args := append(composeArgs(mode), "run", "--rm", "--no-deps",
		"-e", "PKG="+tc.pkg, "-e", "VERSION="+tc.version)
	for _, e := range tc.env {
		args = append(args, "-e", e)
	}
	args = append(args, "client-"+tc.client)
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	m := installedLine.FindStringSubmatch(stdout.String())
	if m == nil {
		t.Fatalf("no AIRLOCK_E2E_INSTALLED line in output:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}
	return m[1]
}

func composeArgs(mode string) []string {
	args := []string{"compose", "-f", "../../deploy/compose/compose.yaml"}
	if mode == "fixtures" {
		args = append(args, "-f", "../../deploy/compose/compose.fixtures.yaml")
	}
	return args
}

type counts struct{ hits, misses float64 }

var sample = regexp.MustCompile(`^(proxy_cache_(?:hits|misses)_total)\{([^}]*)\}\s+(\S+)$`)

// artifactCounts reads the engine's artifact cache hit and miss counters for
// one ecosystem from its Prometheus endpoint.
func artifactCounts(t *testing.T, engineURL, ecosystem string) counts {
	t.Helper()
	resp := get(t, engineURL+"/metrics")
	defer func() { _ = resp.Body.Close() }() // Read-only; a close error changes nothing.
	var c counts
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		m := sample.FindStringSubmatch(sc.Text())
		if m == nil || !hasLabel(m[2], "ecosystem", ecosystem) || !hasLabel(m[2], "kind", "artifact") {
			continue
		}
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			t.Fatalf("parse %q: %v", sc.Text(), err)
		}
		if m[1] == "proxy_cache_hits_total" {
			c.hits += v
		} else {
			c.misses += v
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	return c
}

func hasLabel(labels, name, value string) bool {
	return strings.Contains(","+labels+",", fmt.Sprintf(",%s=%q,", name, value))
}

func engineURL() string {
	return envOr("E2E_ENGINE_URL", "http://127.0.0.1:"+envOr("AIRLOCK_ENGINE_PORT", "8080"))
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// TestRewrittenLinksWorkFromHost guards the engine's base URL: it rewrites
// download links to it, so a link in a packument must be fetchable from the
// host as well as from the client containers (which share the engine's
// network namespace and are covered by TestInstallThroughEngine).
func TestRewrittenLinksWorkFromHost(t *testing.T) {
	pkg := cases[envOr("E2E_UPSTREAM", "fixtures")][0] // npm
	base := engineURL()
	var packument struct {
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	getJSON(t, base+"/npm/"+pkg.pkg, &packument)
	tarball := packument.Versions[pkg.version].Dist.Tarball
	if !strings.HasPrefix(tarball, base+"/") {
		t.Fatalf("tarball link %q does not point at the engine's host address %s", tarball, base)
	}
	resp := get(t, tarball)
	defer func() { _ = resp.Body.Close() }() // Read-only; a close error changes nothing.
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s from the host: status %d", tarball, resp.StatusCode)
	}
}

func get(t *testing.T, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return resp
}

func getJSON(t *testing.T, url string, v any) {
	t.Helper()
	resp := get(t, url)
	defer func() { _ = resp.Body.Close() }() // Read-only; a close error changes nothing.
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d", url, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("decode %s: %v", url, err)
	}
}
