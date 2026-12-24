//go:build integration

package store_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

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

// TestDecisionChanges: decision.changed is told of a state that changed,
// and of a first decision that is not allowed; not of a first allowed
// decision, the same state again, or a change of shadow state only.
func TestDecisionChanges(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, identitystore.New(pool, clk, id.NewULID(clk)), id.NewULID(clk), key(1))
	var got []policy.DecisionChange
	s.OnDecisionChange(func(_ context.Context, _ pgx.Tx, cs []policy.DecisionChange) error {
		got = append(got, cs...)
		return nil
	})
	ctx := t.Context()
	verdict := func(vid int64, state, shadow string, m ...rules.Match) policy.Verdict {
		return policy.Verdict{VersionID: vid, PURL: fmt.Sprintf("pkg:npm/d@1.0.%d", vid), Outcome: rules.Outcome{State: state, Shadow: shadow, Matches: m}}
	}
	deny := rules.Match{Rule: "org/bad", Mode: rules.ModeEnforce, Effect: "deny"}
	watch := rules.Match{Rule: "org/watch", Mode: rules.ModeMonitor, Effect: "deny"}
	steps := []struct {
		v    policy.Verdict
		want string // from>to, or empty for no event
	}{
		{verdict(1, rules.Allowed, rules.Allowed), ""},
		{verdict(2, rules.Denied, rules.Denied, deny), ">denied"},
		{verdict(1, rules.Allowed, rules.Denied, watch), ""},
		{verdict(1, rules.Denied, rules.Denied, deny, watch), "allowed>denied"},
		{verdict(1, rules.Denied, rules.Denied, deny, watch), ""},
		{verdict(2, rules.Allowed, rules.Allowed), "denied>allowed"},
	}
	for i, st := range steps {
		got = nil
		if _, err := s.Record(ctx, []policy.Verdict{st.v}, "policy changed"); err != nil {
			t.Fatal(err)
		}
		switch {
		case st.want == "" && len(got) != 0:
			t.Errorf("step %d: told %+v", i, got)
		case st.want == "":
		case len(got) != 1 || got[0].From+">"+got[0].To != st.want || got[0].PURL != st.v.PURL || got[0].Cause != "policy changed" || !got[0].At.Equal(t0):
			t.Errorf("step %d: told %+v, want %s", i, got, st.want)
		case st.v.Outcome.State == rules.Denied && (len(got[0].Rules) != 1 || got[0].Rules[0] != "org/bad"):
			t.Errorf("step %d: rules %v, want the enforce rule only", i, got[0].Rules)
		}
	}
}
