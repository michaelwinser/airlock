//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// TestDeclared: a CI job sends build metadata and its lockfile to the
// edge; the build shows them, and a dependency served from a warm client
// cache is reported as declared but not fetched (ROADMAP M5, ADR-0016).
func TestDeclared(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture packages")
	}
	project := fmt.Sprintf("e2e/declared-%d", time.Now().UnixNano())
	ref := project + "~b1"
	const n = "airlock-fixture-hello"
	// The build fetches 1.0.0; 1.1.0 is in the client's cache, so it never
	// reaches Airlock.
	if code, body := fetchWith(t, "/npm/"+n+"/-/"+n+"-1.0.0.tgz", ref); code != 200 {
		t.Fatalf("fetch: %d %q", code, body)
	}
	if code, body := put(t, "/airlock/v1/build", ref, `{"commit":"abc123","branch":"main","pipeline_url":"https://ci.example/run/1"}`); code != 202 {
		t.Fatalf("metadata: %d %s", code, body)
	}
	lock := `{"name":"app","lockfileVersion":3,"requires":true,"packages":{
		"":{"name":"app","dependencies":{"` + n + `":"1.0.0","dep":"1.1.0"}},
		"node_modules/` + n + `":{"version":"1.0.0"},
		"node_modules/dep/node_modules/` + n + `":{"version":"1.1.0","dev":true}}}`
	code, body := put(t, "/airlock/v1/build/declared?file=package-lock.json", ref, lock)
	var res struct{ Components, Parts int }
	if code != 202 || json.Unmarshal([]byte(body), &res) != nil || res.Components != 2 || res.Parts != 1 {
		t.Fatalf("declared: %d %s", code, body)
	}
	if code, body := put(t, "/airlock/v1/build/declared?file=package.json", ref, `{"dependencies":{"x":"^1"}}`); code != 400 || !strings.Contains(body, "upload its lockfile") {
		t.Errorf("a manifest: %d %s, want 400", code, body)
	}
	if code, _ := put(t, "/airlock/v1/build", project, `{"commit":"x"}`); code != 401 {
		t.Errorf("metadata without a build: %d, want 401", code)
	}

	c := cpClient(t)
	var b *gen.BuildDetail
	waitFor(t, ref+" reconciled", func() bool {
		r, err := c.GetBuildWithResponse(t.Context(), ref)
		if err != nil || r.JSON200 == nil {
			return false
		}
		b = r.JSON200
		return b.Versions == 1 && b.Metadata != nil && b.DeclaredFiles != nil && len(*b.DeclaredFiles) == 1
	})
	if m := b.Metadata; m.Commit == nil || *m.Commit != "abc123" || m.Branch == nil || *m.Branch != "main" {
		t.Errorf("metadata %+v", m)
	}
	if len(b.Components) != 1 || b.Components[0].Version != "1.0.0" || b.Components[0].Declared == nil || !*b.Components[0].Declared {
		t.Errorf("fetched components %+v: want 1.0.0, declared", b.Components)
	}
	if only := deref(b.DeclaredOnly); len(only) != 1 || only[0].Purl != "pkg:npm/"+n || only[0].Version != "1.1.0" {
		t.Errorf("declared only %+v: want the cached 1.1.0", only)
	}
	checkDeclaredSBOM(t, ref)
}

// checkDeclaredSBOM: the build's SBOM has both versions, marked.
func checkDeclaredSBOM(t *testing.T, ref string) {
	t.Helper()
	r, err := cpClient(t).GetBuildSbomWithResponse(t.Context(), ref, nil)
	if err != nil || r.StatusCode() != 200 {
		t.Fatalf("SBOM: %v %s", err, r.Body)
	}
	var bom struct {
		Components []struct {
			Version    string
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(r.Body, &bom); err != nil || len(bom.Components) != 2 {
		t.Fatalf("SBOM components: %v %s", err, r.Body)
	}
	for _, comp := range bom.Components {
		observed := comp.Version == "1.0.0"
		if !hasProp(comp.Properties, "airlock:declared", "true") || !hasProp(comp.Properties, "airlock:observed", fmt.Sprint(observed)) {
			t.Errorf("SBOM %s: %+v", comp.Version, comp.Properties)
		}
	}
}

func put(t *testing.T, path, identity, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, edgeURL()+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+identity)
	resp, err := edgeClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }() // Read-only.
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}
