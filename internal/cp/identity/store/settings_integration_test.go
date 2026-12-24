//go:build integration

package store_test

import (
	"strings"
	"testing"

	auditq "github.com/michaelwinser/airlock/internal/cp/audit/query"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

func TestSettings(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, id.NewULID(clk))
	ctx := t.Context()

	if got, err := s.Settings(ctx); err != nil || got.RequireRegisteredProject || got.UpdatedAt != nil {
		t.Fatalf("defaults: %+v (%v), want off and never changed", got, err)
	}
	on, off := true, false
	for i, step := range []struct {
		set     *bool
		want    bool
		changed bool
	}{
		{&on, true, true},
		{&on, true, false}, // no change: not written or audited
		{nil, true, false},
		{&off, false, true},
	} {
		got, err := s.UpdateSettings(ctx, "admin", identity.SettingsUpdate{RequireRegisteredProject: step.set})
		if err != nil || got.RequireRegisteredProject != step.want || got.UpdatedAt == nil {
			t.Errorf("step %d: %+v (%v), want require %v", i, got, err, step.want)
		}
		if read, _ := s.Settings(ctx); read.RequireRegisteredProject != step.want {
			t.Errorf("step %d: read back %+v", i, read)
		}
	}
	// Registered paths, in byte order; observed projects are not listed.
	for _, p := range []string{"team-a0/x", "team-a/api", "team-a-b/web"} {
		if _, err := s.CreateProject(ctx, "admin", p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Observe(ctx, []shared.Identity{{Project: "team-c/observed"}}); err != nil {
		t.Fatal(err)
	}
	if paths, err := s.RegisteredPaths(ctx); err != nil || strings.Join(paths, " ") != "team-a-b/web team-a/api team-a0/x" {
		t.Errorf("registered paths %q (%v)", paths, err)
	}

	entries, err := auditq.New(pool).Entries(ctx, "org:default")
	if err != nil || len(entries) != 2 {
		t.Fatalf("audit entries %d (%v), want 2: on, then off", len(entries), err)
	}
	for _, e := range entries {
		if e.Action != "settings.update" || e.Actor != "admin" || len(e.Before) == 0 || len(e.After) == 0 {
			t.Errorf("audit entry %+v", e)
		}
	}
}
