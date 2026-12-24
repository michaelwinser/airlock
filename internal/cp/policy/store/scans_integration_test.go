//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// TestScanVerdicts: verdicts are recorded once per event ID, read newest
// first with their findings, fire the hook only when new, and show in why.
func TestScanVerdicts(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	ids := id.NewULID(clk)
	s := store.New(pool, clk, identitystore.New(pool, clk, ids), ids, key(1))
	var hooked []policy.ScanVerdict
	s.OnScanVerdict(func(_ context.Context, _ pgx.Tx, vs []policy.ScanVerdict) error {
		hooked = append(hooked, vs...)
		return nil
	})
	ctx := t.Context()
	const purl = "pkg:npm/mal@1.0.0"
	edge := ids.New()
	first := policy.ScanVerdict{ID: ids.New(), PURL: purl, Scanner: "clamav", Outcome: policy.ScanPass, EdgeID: edge, At: t0}
	second := policy.ScanVerdict{
		ID: ids.New(), PURL: purl, Scanner: "clamav", Outcome: policy.ScanFail, Reason: "Eicar-Test-Signature FOUND", Filename: "mal-1.0.0.tgz",
		Findings: []policy.ScanFinding{{Severity: "critical", Title: "Eicar-Test-Signature"}}, EdgeID: edge, At: t0.Add(time.Minute),
	}
	if n, dup, err := s.RecordScanVerdicts(ctx, []policy.ScanVerdict{first, second}); err != nil || n != 2 || dup != 0 {
		t.Fatalf("record: %d %d %v", n, dup, err)
	}
	if n, dup, err := s.RecordScanVerdicts(ctx, []policy.ScanVerdict{second}); err != nil || n != 0 || dup != 1 {
		t.Fatalf("redelivered: %d %d %v", n, dup, err)
	}
	if len(hooked) != 2 {
		t.Errorf("hook got %d verdicts, want 2 (none for the duplicate)", len(hooked))
	}
	got, err := s.ScanVerdicts(ctx, purl)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != second.ID || got[0].Reason != second.Reason || len(got[0].Findings) != 1 || got[0].Findings[0].Title != "Eicar-Test-Signature" ||
		got[0].EdgeID != edge || got[0].Filename != "mal-1.0.0.tgz" || got[1].Outcome != policy.ScanPass || got[1].Findings == nil {
		t.Errorf("verdicts %+v", got)
	}
	w, err := s.Why(ctx, purl)
	if err != nil || len(w.Scans) != 2 {
		t.Errorf("why: %+v %v", w.Scans, err)
	}
}

// TestRescanRequests: a verdict's rescans become the version's requests,
// keeping when each was first made; those with a path are in the
// snapshot; deciding the version without them ends them.
func TestRescanRequests(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	ids := id.NewULID(clk)
	s := store.New(pool, clk, identitystore.New(pool, clk, ids), ids, key(1))
	ctx := t.Context()
	const purl = "pkg:npm/x@1.0.0"
	allowed := rules.Outcome{State: rules.Allowed, Shadow: rules.Allowed}
	ask := policy.Verdict{VersionID: 7, PURL: purl, Outcome: allowed, Rescans: []policy.Rescan{
		{Scanner: "clamav", Rule: "p/scan", Filename: "x-1.0.0.tgz", Path: "/npm/x/-/x-1.0.0.tgz"},
		{Scanner: "sandbox", Rule: "p/sandbox"}, // Never served whole: no path.
	}}
	if _, err := s.Record(ctx, []policy.Verdict{ask}, "policy changed"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	if _, err := s.Record(ctx, []policy.Verdict{ask}, "policy changed"); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Snapshot(ctx, snapshot.SchemaV2)
	if err != nil {
		t.Fatal(err)
	}
	content := open(t, snap, key(1))
	want := []snapshot.ScanRequest{{PURL: purl, Scanner: "clamav", Filename: "x-1.0.0.tgz", Path: "/npm/x/-/x-1.0.0.tgz", Since: t0}}
	if content.Scans == nil || !cmp.Equal(content.Scans.Requested, want) {
		t.Errorf("snapshot scans %+v, want %+v", content.Scans, want)
	}
	w, err := s.Why(ctx, purl)
	if err != nil || len(w.Rescans) != 2 || w.Rescans[0] != (policy.Rescan{Scanner: "clamav", Rule: "p/scan", RequestedAt: t0}) {
		t.Errorf("why rescans %+v %v", w.Rescans, err)
	}
	if _, err := s.Record(ctx, []policy.Verdict{{VersionID: 7, PURL: purl, Outcome: allowed}}, "scan verdict"); err != nil {
		t.Fatal(err)
	}
	if w, _ := s.Why(ctx, purl); len(w.Rescans) != 0 {
		t.Errorf("after the verdicts: %+v", w.Rescans)
	}
	if snap, err = s.Snapshot(ctx, snapshot.SchemaV2); err != nil {
		t.Fatal(err)
	}
	if content := open(t, snap, key(1)); content.Scans != nil {
		t.Errorf("snapshot still asks: %+v", content.Scans)
	}
}

// TestLatestScans: each scanner's latest verdict on each version.
func TestLatestScans(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	ids := id.NewULID(clk)
	s := store.New(pool, clk, identitystore.New(pool, clk, ids), ids, key(1))
	ctx := t.Context()
	edge := ids.New()
	v := func(purl, scanner, outcome string, at time.Time) policy.ScanVerdict {
		return policy.ScanVerdict{ID: ids.New(), PURL: purl, Scanner: scanner, Outcome: outcome, EdgeID: edge, At: at}
	}
	if _, _, err := s.RecordScanVerdicts(ctx, []policy.ScanVerdict{
		v("pkg:npm/a@1", "clamav", policy.ScanPass, t0), v("pkg:npm/a@1", "clamav", policy.ScanFail, t0.Add(time.Minute)),
		v("pkg:npm/a@1", "sandbox", policy.ScanError, t0), v("pkg:npm/b@1", "clamav", policy.ScanPass, t0),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LatestScans(ctx, []string{"pkg:npm/a@1", "pkg:npm/c@1"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]rules.Scanned{"pkg:npm/a@1": {
		"clamav": {Outcome: policy.ScanFail, At: t0.Add(time.Minute)}, "sandbox": {Outcome: policy.ScanError, At: t0},
	}}
	if !cmp.Equal(got, want) {
		t.Errorf("latest %+v", got)
	}
}
