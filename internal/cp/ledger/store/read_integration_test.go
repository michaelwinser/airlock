//go:build integration

package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store"
)

func TestReads(t *testing.T) {
	s, _, edge, gen := newStore(t)
	ctx := t.Context()
	ev := func(identity, version string, at time.Time) ledger.Event {
		e := artifact(gen, identity, at)
		e.Version, e.Filename = version, "lodash-"+version+".tgz"
		return e
	}
	serde := artifact(gen, "team-a/api~b2", t0.Add(3*time.Minute))
	serde.Ecosystem, serde.Package, serde.Version, serde.Filename = "cargo", "pkg:cargo/serde", "1.0.0", "serde-1.0.0.crate"
	if _, err := s.Ingest(ctx, edge, []ledger.Event{
		ev("team-a/api~b1", "4.17.21", t0),
		ev("team-a/api~b2", "4.17.21", t0.Add(time.Minute)),
		ev("team-b/web~r9", "4.17.20", t0.Add(2*time.Minute)),
		ev("team-c/cli", "4.17.21", t0.Add(4*time.Minute)), // no build
		serde,
	}); err != nil {
		t.Fatal(err)
	}

	// Every user of lodash, most recent first, two at a time.
	all := allUsers(t, s, "pkg:npm/lodash")
	want := []useRow{{"team-c/cli", "4.17.21", 0, ""}, {"team-b/web", "4.17.20", 1, "r9"}, {"team-a/api", "4.17.21", 2, "b2"}}
	if diff := cmp.Diff(want, flat(all)); diff != "" {
		t.Errorf("lodash users (-want +got):\n%s", diff)
	}
	if full, next, err := s.PackageUsers(ctx, "pkg:npm/lodash", "", ledger.Page{Limit: 3}); err != nil || len(full) != 3 || next != "" {
		t.Errorf("an exactly full last page: %d uses, next %q (%v), want 3 and no cursor", len(full), next, err)
	}
	one, _, err := s.PackageUsers(ctx, "pkg:npm/lodash", "4.17.20", ledger.Page{})
	if err != nil || len(one) != 1 || one[0].Project != "team-b/web" {
		t.Errorf("users of 4.17.20: %+v (%v)", one, err)
	}
	if none, next, err := s.PackageUsers(ctx, "pkg:npm/nope", "", ledger.Page{}); err != nil || len(none) != 0 || next != "" {
		t.Errorf("users of an unknown package: %v %q %v", none, next, err)
	}
	if _, _, err := s.PackageUsers(ctx, "pkg:npm/lodash", "", ledger.Page{Cursor: "nope!"}); !errors.Is(err, ledger.ErrBadCursor) {
		t.Errorf("bad cursor: %v", err)
	}

	usage, _, err := s.ProjectUsage(ctx, all[2].ProjectID, ledger.Page{})
	if err != nil || len(usage) != 2 || usage[0].Package != "pkg:cargo/serde" || usage[1].Package != "pkg:npm/lodash" {
		t.Errorf("team-a/api usage %+v (%v)", usage, err)
	}

	builds, _, err := s.Builds(ctx, all[2].ProjectID, ledger.Page{})
	if err != nil || len(builds) != 2 || builds[0].Name != "b2" || builds[0].Versions != 2 || builds[1].Name != "b1" {
		t.Fatalf("team-a/api builds %+v (%v)", builds, err)
	}
	b2, err := s.Build(ctx, builds[0].ID)
	for i, c := range b2.Components { // Catalog IDs: present, then compared by name below.
		if c.VersionID == 0 {
			t.Errorf("component %+v has no version ID", c)
		}
		b2.Components[i].VersionID = 0
	}
	wantComponents := []ledger.Component{
		{Package: "pkg:cargo/serde", Version: "1.0.0", FirstAt: t0.Add(3 * time.Minute), Observed: true},
		{Package: "pkg:npm/lodash", Version: "4.17.21", FirstAt: t0.Add(time.Minute), Observed: true},
	}
	if err != nil || !cmp.Equal(b2.Components, wantComponents) || !b2.LastAt.Equal(t0.Add(3*time.Minute)) {
		t.Errorf("build b2 %+v (%v)", b2, err)
	}
	checkProjectComponents(t, s, all[2].ProjectID)
	if empty, err := s.Build(ctx, gen.New()); err != nil || len(empty.Components) != 0 {
		t.Errorf("unknown build %+v (%v)", empty, err)
	}
}

// checkProjectComponents: TestReads's team-a/api used both versions on
// t0's day, lodash first in b1, and nothing before.
func checkProjectComponents(t *testing.T, s *store.Store, projectID string) {
	t.Helper()
	ctx := t.Context()
	cs, err := s.ProjectComponents(ctx, projectID, t0, t0)
	for i := range cs {
		cs[i].VersionID = 0
	}
	wantProject := []ledger.Component{
		{Package: "pkg:cargo/serde", Version: "1.0.0", FirstAt: t0.Add(3 * time.Minute), Observed: true},
		{Package: "pkg:npm/lodash", Version: "4.17.21", FirstAt: t0, Observed: true},
	}
	if err != nil || !cmp.Equal(cs, wantProject) {
		t.Errorf("team-a/api components %+v (%v)", cs, err)
	}
	if before, err := s.ProjectComponents(ctx, projectID, t0.AddDate(0, 0, -9), t0.AddDate(0, 0, -1)); err != nil || len(before) != 0 {
		t.Errorf("before any use: %+v (%v)", before, err)
	}
}

type useRow struct {
	Project, Version string
	Builds           int64
	LastBuild        string
}

func flat(uses []ledger.Use) []useRow {
	var out []useRow
	for _, u := range uses {
		r := useRow{u.Project, u.Version, u.Builds, ""}
		if u.LastBuild != nil {
			r.LastBuild = u.LastBuild.Name
		}
		out = append(out, r)
	}
	return out
}

// allUsers pages through a package's users two at a time.
func allUsers(t *testing.T, s *store.Store, pkg string) []ledger.Use {
	t.Helper()
	var all []ledger.Use
	cursor := ""
	for pages := 0; ; pages++ {
		uses, next, err := s.PackageUsers(t.Context(), pkg, "", ledger.Page{Cursor: cursor, Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, uses...)
		if next == "" {
			return all
		}
		if pages > 1 {
			t.Fatal("pages do not end: three users in pages of two are two pages")
		}
		cursor = next
	}
}
