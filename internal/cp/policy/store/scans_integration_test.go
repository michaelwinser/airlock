//go:build integration

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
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
