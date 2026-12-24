//go:build integration

package store_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func advisory(t *testing.T, id string, modified time.Time, pkg string) vuln.Advisory {
	t.Helper()
	a, err := vuln.ParseOSV(fmt.Appendf(nil, `{"id":%q,"modified":%q,"summary":"s","affected":[{"package":{"ecosystem":"npm","name":%q}}]}`,
		id, modified.Format(time.RFC3339), pkg))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestUpsert(t *testing.T) {
	pool, _ := pgtest.New(t)
	s := store.New(pool, clocktest.New(t0))
	ctx := t.Context()
	var changed []string
	record := func(_ context.Context, _ pgx.Tx, ids []string) error { changed = append(changed, ids...); return nil }
	upsert := func(as ...vuln.Advisory) int {
		t.Helper()
		changed = nil
		n, err := s.Upsert(ctx, as, record)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	if n := upsert(advisory(t, "GHSA-1", t0, "a"), advisory(t, "GHSA-2", t0, "b")); n != 2 || !slices.Equal(changed, []string{"GHSA-1", "GHSA-2"}) {
		t.Fatalf("insert: %d %v", n, changed)
	}
	if n := upsert(advisory(t, "GHSA-1", t0, "a"), advisory(t, "GHSA-2", t0.Add(-time.Hour), "b")); n != 0 || changed != nil {
		t.Errorf("same or older versions changed something: %d %v", n, changed)
	}
	if n := upsert(advisory(t, "GHSA-1", t0.Add(time.Hour), "c")); n != 1 {
		t.Errorf("newer version: %d", n)
	}
	var pkgs []string
	rows, _ := pool.Query(ctx, `SELECT package_purl FROM vuln.advisory_packages WHERE advisory_id = 'GHSA-1'`)
	pkgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(pkgs, []string{"pkg:npm/c"}) {
		t.Errorf("packages after modification: %v, %v", pkgs, err)
	}
	var history int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vuln.advisory_history WHERE advisory_id = 'GHSA-1' AND modified = $1`, t0).Scan(&history); err != nil || history != 1 {
		t.Errorf("history rows %d, %v", history, err)
	}
}

func TestFeeds(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk)
	ctx := t.Context()
	if _, ok, err := s.Feed(ctx, "npm"); ok || err != nil {
		t.Fatalf("unsynced feed: %v %v", ok, err)
	}
	if err := s.Failed(ctx, "npm", "osv unreachable"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	if err := s.Succeeded(ctx, "npm", t0); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	if err := s.Succeeded(ctx, "npm", t0.Add(-time.Hour)); err != nil { // The watermark never goes back.
		t.Fatal(err)
	}
	f, ok, err := s.Feed(ctx, "npm")
	if err != nil || !ok || !f.Watermark.Equal(t0) || f.LastError != "" || !f.BootstrappedAt.Equal(t0.Add(time.Minute)) || !f.SyncedAt.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("feed %+v, %v", f, err)
	}
	if err := s.Failed(ctx, "npm", "boom"); err != nil {
		t.Fatal(err)
	}
	feeds, n, err := s.Feeds(ctx)
	if err != nil || len(feeds) != 1 || feeds[0].LastError != "boom" || !feeds[0].Watermark.Equal(t0) || n != 0 {
		t.Errorf("feeds %+v, %d, %v", feeds, n, err)
	}
}
