package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSBOM(t *testing.T) {
	t.Parallel()
	var (
		mu    sync.Mutex
		asked []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.EscapedPath()+"?"+r.URL.RawQuery)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
		_, _ = io.WriteString(w, `{"bomFormat":"CycloneDX"}`)
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	if got := airlockctl(t, vars, "sbom", "build", "team-a/api~b1"); got.code != 0 || got.stdout != `{"bomFormat":"CycloneDX"}` {
		t.Errorf("sbom build: %d %q %s", got.code, got.stdout, got.stderr)
	}
	out := filepath.Join(t.TempDir(), "p.spdx.json")
	got := airlockctl(t, vars, "sbom", "project", "team-a/api", "--format", "spdx", "--since", "2026-12-01", "--out", out)
	if b, err := os.ReadFile(out); got.code != 0 || err != nil || string(b) != `{"bomFormat":"CycloneDX"}` || !strings.Contains(got.stdout, "wrote "+out) {
		t.Errorf("sbom project --out: %d %q %s %v", got.code, got.stdout, got.stderr, err)
	}
	if got := airlockctl(t, vars, "sbom", "project", "team-a/api", "--branch", "main"); got.code != 0 {
		t.Errorf("sbom project --branch: %d %s", got.code, got.stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 3 || asked[0] != "/v1/builds/team-a%2Fapi~b1/sbom?format=cyclonedx" || asked[1] != "/v1/projects/team-a%2Fapi/sbom?format=spdx&since=2026-12-01" ||
		asked[2] != "/v1/projects/team-a%2Fapi/sbom?format=cyclonedx&branch=main" {
		t.Errorf("asked %q", asked)
	}
	for _, args := range [][]string{
		{"sbom", "build", "x~y", "--format", "xml"},
		{"sbom", "project", "p", "--since", "yesterday"},
		{"sbom", "project", "p", "--since", "2026-12-01", "--branch", "main"},
	} {
		if got := airlockctl(t, vars, args...); got.code == 0 {
			t.Errorf("%v: exit 0", args)
		}
	}
}
