package upstream_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/catalog/upstream"
	"github.com/michaelwinser/airlock/test/fixtureregistry"
)

var t0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// fixtures serves the fixture registry and returns base URLs for it.
func fixtures(t *testing.T) map[string]string {
	t.Helper()
	var base string
	srv := httptest.NewUnstartedServer(nil)
	srv.Start()
	t.Cleanup(srv.Close)
	base = srv.URL
	reg, err := fixtureregistry.New(fixtureregistry.Options{BaseURL: base, Catalog: fixtureregistry.DefaultCatalog(), Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = reg
	return map[string]string{"npm": base + "/npm", "pypi": base + "/pypi", "cargo": base + "/cargo", "gem": base + "/gem", "golang": base + "/go"}
}

// TestRegistries reads each day-one ecosystem's releases, with publish
// times, from its registry's API.
func TestRegistries(t *testing.T) {
	t.Parallel()
	src, err := upstream.Registries(fixtures(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Licenses come per version from npm, Cargo and RubyGems only.
	licensed := map[string]string{"pkg:npm/airlock-fixture-hello": "MIT", "pkg:cargo/airlock-fixture-hello": "MIT", "pkg:gem/airlock-fixture-hello": "MIT"}
	for pkg, prefix := range map[string]string{
		"pkg:npm/airlock-fixture-hello":          "",
		"pkg:pypi/airlock-fixture-hello":         "",
		"pkg:cargo/airlock-fixture-hello":        "",
		"pkg:gem/airlock-fixture-hello":          "",
		"pkg:golang/fixtures.airlock.test/hello": "v",
	} {
		rs, err := src.Releases(t.Context(), pkg)
		if err != nil {
			t.Errorf("%s: %v", pkg, err)
			continue
		}
		got := map[string]time.Time{}
		for _, r := range rs {
			got[r.Version] = r.PublishedAt
			if r.License != licensed[pkg] {
				t.Errorf("%s %s: license %q, want %q", pkg, r.Version, r.License, licensed[pkg])
			}
		}
		want := map[string]time.Time{prefix + "1.0.0": t0.Add(-365 * 24 * time.Hour), prefix + "1.1.0": t0.Add(-24 * time.Hour)}
		for v, at := range want {
			if !got[v].Equal(at) {
				t.Errorf("%s %s published %v; want %v (all: %v)", pkg, v, got[v], at, rs)
			}
		}
	}
	if _, err := src.Releases(t.Context(), "pkg:maven/a/b"); !errors.Is(err, upstream.ErrUnsupported) {
		t.Errorf("maven: %v", err)
	}
	if _, err := src.Releases(t.Context(), "pkg:npm/airlock-fixture-nonesuch"); !errors.Is(err, upstream.ErrNotFound) {
		t.Errorf("an unknown package: %v; want ErrNotFound", err)
	}
}

var _ catalog.Upstream = fakeSource(nil)

type fakeSource map[string][]catalog.Release

func (f fakeSource) Releases(_ context.Context, pkg string) ([]catalog.Release, error) {
	if rs, ok := f[pkg]; ok {
		return rs, nil
	}
	if pkg == "pkg:npm/private" {
		return nil, upstream.ErrNotFound
	}
	return nil, errors.New("registry down")
}
