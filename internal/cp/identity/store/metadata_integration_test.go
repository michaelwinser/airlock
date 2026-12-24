//go:build integration

package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

func TestBuildMetadata(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, id.NewULID(clk))
	ctx := t.Context()
	b1 := shared.Identity{Project: "team-a/api", Build: "b1"}
	start, end := t0.Add(-time.Hour), t0

	// ci end arrives before ci begin: begin's older branch must not
	// replace end's, and its other fields still land.
	if err := s.SetBuildMetadata(ctx, b1, identity.BuildMetadata{Branch: "release", FinishedAt: &end}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBuildMetadata(ctx, b1, identity.BuildMetadata{Commit: "abc", Branch: "main", PipelineURL: "https://ci.example/1", StartedAt: &start}, t0); err != nil {
		t.Fatal(err)
	}
	got, err := s.BuildByName(ctx, b1)
	if err != nil {
		t.Fatal(err)
	}
	want := identity.BuildMetadata{Commit: "abc", Branch: "release", PipelineURL: "https://ci.example/1", StartedAt: &start, FinishedAt: &end}
	if diff := cmp.Diff(want, got.Metadata); diff != "" {
		t.Errorf("metadata (-want +got):\n%s", diff)
	}
	byID, err := s.BuildsByIDs(ctx, []string{got.ID})
	if err != nil || byID[got.ID].Metadata.Commit != "abc" {
		t.Errorf("BuildsByIDs: %+v, %v", byID, err)
	}

	clk.Advance(time.Second)
	b2 := shared.Identity{Project: "team-a/api", Build: "b2"}
	if err := s.SetBuildMetadata(ctx, b2, identity.BuildMetadata{Branch: "release"}, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	latest, err := s.LatestBuild(ctx, got.ProjectID, "release")
	if err != nil || latest.Name != "b2" {
		t.Errorf("latest on release: %+v, %v; want b2", latest, err)
	}
	if _, err := s.LatestBuild(ctx, got.ProjectID, "nope"); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("latest on nope: %v", err)
	}
	if err := s.SetBuildMetadata(ctx, shared.Identity{Project: "team-a/api"}, identity.BuildMetadata{Commit: "x"}, t0); !errors.Is(err, identity.ErrInvalid) {
		t.Errorf("no build: %v", err)
	}
}
