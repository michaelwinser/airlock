//go:build integration

package store_test

import (
	"testing"
	"time"

	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// TestWhy: the decision with its history, the first snapshot revision
// carrying its current state, and the age rules for its ecosystem.
func TestWhy(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, identitystore.New(pool, clk, id.NewULID(clk)), id.NewULID(clk), key(1))
	ctx := t.Context()
	doc, err := policy.ParseDocument("org", v2policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Apply(ctx, "admin", doc); err != nil {
		t.Fatal(err)
	}
	const purl = "pkg:npm/z@1.0.0"
	verdict := func(state string) []policy.Verdict {
		o := rules.Outcome{State: state, Shadow: state}
		if state == rules.Denied {
			o.Matches = []rules.Match{{Rule: "org/malware", Mode: "enforce", Effect: "deny", Evidence: []string{"MAL-1"}}}
		}
		return []policy.Verdict{{VersionID: 7, PURL: purl, Outcome: o}}
	}
	if _, err := s.Record(ctx, verdict(rules.Allowed), "new version"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	first, err := s.Snapshot(ctx, snapshot.SchemaV2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Record(ctx, verdict(rules.Denied), "advisories changed"); err != nil {
		t.Fatal(err)
	}
	w, err := s.Why(ctx, purl)
	if err != nil {
		t.Fatal(err)
	}
	if w.Decision == nil || w.Decision.State != rules.Denied || len(w.History) != 2 || w.Revision != 0 {
		t.Errorf("before a snapshot carries the denial: %+v; want denied, two events, no revision", w)
	}
	clk.Advance(time.Minute)
	second, err := s.Snapshot(ctx, snapshot.SchemaV2)
	if err != nil {
		t.Fatal(err)
	}
	if second.Revision <= first.Revision {
		t.Fatalf("revisions %d then %d", first.Revision, second.Revision)
	}
	if w, err = s.Why(ctx, purl); err != nil || w.Revision != second.Revision || !w.RevisionAt.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("after: revision %d at %s, %v; want %d", w.Revision, w.RevisionAt, err, second.Revision)
	}
	// npm: the 3d rule (not golang) and the 7d npm rule, and the monitor
	// 30d rule, which applies to every ecosystem.
	if len(w.Cooldown) != 3 || w.Cooldown[1].Age != 7*24*time.Hour || w.Cooldown[2].Mode != rules.ModeMonitor {
		t.Errorf("cooldown %+v", w.Cooldown)
	}
	unseen, err := s.Why(ctx, "pkg:golang/x.test/m@v1.0.0")
	if err != nil || unseen.Decision != nil || len(unseen.Cooldown) != 1 {
		t.Errorf("unseen golang version: %+v, %v; want no decision and only the monitor rule", unseen, err)
	}
}
