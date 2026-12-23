//go:build integration

package store_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	auditq "github.com/michaelwinser/airlock/internal/cp/audit/query"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 123456789, time.UTC)

func TestProjects(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, id.NewULID(clk))
	ctx := t.Context()

	p, err := s.CreateProject(ctx, "admin", "team-a/payments-api")
	if err != nil {
		t.Fatal(err)
	}
	if p.Path != "team-a/payments-api" || !p.CreatedAt.Equal(t0.Truncate(time.Microsecond)) || len(p.ID) != 26 {
		t.Errorf("created %+v", p)
	}
	for _, get := range []func() (identity.Project, error){
		func() (identity.Project, error) { return s.ProjectByID(ctx, p.ID) },
		func() (identity.Project, error) { return s.ProjectByPath(ctx, p.Path) },
	} {
		got, err := get()
		if err != nil || !cmp.Equal(got, p) {
			t.Errorf("read back %+v (%v), want %+v", got, err, p)
		}
	}

	// The change is audited, with the actor and the new object.
	entries, err := auditq.New(pool).Entries(ctx, "project:team-a/payments-api")
	if err != nil || len(entries) != 1 {
		t.Fatalf("audit entries %v (%v), want 1", entries, err)
	}
	var after identity.Project
	if e := entries[0]; e.Actor != "admin" || e.Action != "project.create" || e.Before != nil ||
		json.Unmarshal(e.After, &after) != nil || after.ID != p.ID {
		t.Errorf("audit entry %+v", e)
	}

	if _, err := s.CreateProject(ctx, "admin", "team-a/payments-api"); !errors.Is(err, identity.ErrExists) {
		t.Errorf("duplicate: %v, want ErrExists", err)
	}
	for _, bad := range []string{"", "Payments", "a~b", "a//b", "-x"} {
		if _, err := s.CreateProject(ctx, "admin", bad); !errors.Is(err, identity.ErrInvalid) {
			t.Errorf("CreateProject(%q): %v, want ErrInvalid", bad, err)
		}
	}
	for name, get := range map[string]func() (identity.Project, error){
		"unknown path": func() (identity.Project, error) { return s.ProjectByPath(ctx, "nope") },
		"unknown ID":   func() (identity.Project, error) { return s.ProjectByID(ctx, "01ARZ3NDEKTSV4RRFFQ69G5FAV") },
		"malformed ID": func() (identity.Project, error) { return s.ProjectByID(ctx, "prj_x") },
	} {
		if _, err := get(); !errors.Is(err, identity.ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}
}

func TestProjectsPaginate(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, id.NewULID(clk))
	want := []string{"a", "b", "b/c", "c", "d"}
	for _, path := range []string{"c", "a", "d", "b/c", "b"} {
		if _, err := s.CreateProject(t.Context(), "admin", path); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	after := ""
	for {
		page, err := s.Projects(t.Context(), after, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		for _, p := range page {
			got = append(got, p.Path)
		}
		after = page[len(page)-1].Path
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("paged paths (-want +got):\n%s", diff)
	}
}
