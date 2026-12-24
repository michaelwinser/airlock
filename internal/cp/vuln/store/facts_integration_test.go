//go:build integration

package store_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store"
	"github.com/michaelwinser/airlock/internal/shared/affected"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

func TestIndexAdvisories(t *testing.T) {
	pool, _ := pgtest.New(t)
	s := store.New(pool, clocktest.New(t0))
	ctx := t.Context()
	parse := func(doc string) vuln.Advisory {
		t.Helper()
		a, err := vuln.ParseOSV([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if _, err := s.Upsert(ctx, []vuln.Advisory{
		parse(`{"id":"MAL-1","modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"@evil/pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`),
		parse(`{"id":"GHSA-1","modified":"2026-12-01T00:00:00Z","aliases":["CVE-1"],"database_specific":{"severity":"HIGH"},
		  "affected":[{"package":{"ecosystem":"PyPI","name":"req"},"versions":["1.0"],"ranges":[{"type":"GIT","repo":"r","events":[{"introduced":"abc"}]}]},
		              {"package":{"ecosystem":"Go","name":"example.com/m"},"ranges":[{"type":"GIT","repo":"r","events":[{"introduced":"abc"}]}]},
		              {"package":{"ecosystem":"Maven","name":"a:b"},"versions":["1"]}]}`),
		parse(`{"id":"GHSA-2","modified":"2026-12-01T00:00:00Z","withdrawn":"2026-12-02T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"x"},"versions":["1"]}]}`),
	}, nil); err != nil {
		t.Fatal(err)
	}
	got := map[string][]snapshot.IndexedAdvisory{}
	if err := s.IndexAdvisories(ctx, func(pkg string, a snapshot.IndexedAdvisory) error {
		got[pkg] = append(got[pkg], a)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := map[string][]snapshot.IndexedAdvisory{
		"pkg:npm/%40evil/pkg": {{ID: "MAL-1", Aliases: []string{}, Severity: "unknown", Package: affected.Package{Ranges: [][]affected.Event{{{Introduced: "0"}}}}}},
		"pkg:pypi/req":        {{ID: "GHSA-1", Aliases: []string{"CVE-1"}, Severity: "high", Package: affected.Package{Versions: []string{"1.0"}}}},
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("index (-want +got); withdrawn, GIT-only and other ecosystems left out:\n%s", d)
	}
}
