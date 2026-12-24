//go:build integration

package store_test

import (
	"fmt"
	"sync"
	"testing"

	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// TestRecordConcurrentFirstDecisions: two jobs deciding a new version at
// once (it was served, and release data recorded its publish time) both
// succeed, leaving one decision. Regression: the second insert failed on
// decisions_version_id_key and its job waited 30 s to retry.
func TestRecordConcurrentFirstDecisions(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, identitystore.New(pool, clk, id.NewULID(clk)), id.NewULID(clk), key(1))
	ctx := t.Context()
	for round := range 20 {
		v := []policy.Verdict{{VersionID: int64(100 + round), PURL: fmt.Sprintf("pkg:npm/race@1.0.%d", round), Outcome: rules.Outcome{State: rules.Allowed, Shadow: rules.Allowed}}}
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			wg.Go(func() { _, errs[i] = s.Record(ctx, v, "new version") })
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if d, _, err := s.DecisionFor(ctx, v[0].PURL); err != nil || d.State != rules.Allowed {
			t.Fatalf("round %d: %+v %v", round, d, err)
		}
	}
}
