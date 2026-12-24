//go:build integration

package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	auditq "github.com/michaelwinser/airlock/internal/cp/audit/query"
	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

func doc(t *testing.T, name, rule string) policy.Document {
	t.Helper()
	d, err := policy.ParseDocument(name, "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: "+rule+", effect: deny, mode: enforce}\n")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestPolicies(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, identitystore.New(pool, clk, id.NewULID(clk)), id.NewULID(clk), key(1))
	ctx := t.Context()

	if _, err := s.Policy(ctx, "a"); !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("Policy before apply: %v; want ErrNotFound", err)
	}
	p, changed, err := s.Apply(ctx, "admin", doc(t, "a", "one"))
	if err != nil || !changed || p.Revision != 1 || p.AppliedBy != "admin" || !p.AppliedAt.Equal(t0) || p.Rules[0].ID != "a/one" {
		t.Fatalf("first Apply = %+v, %v, %v", p, changed, err)
	}
	clk.Advance(time.Minute)
	if p, changed, err = s.Apply(ctx, "someone", doc(t, "a", "one")); err != nil || changed || p.Revision != 1 {
		t.Errorf("same source again = %+v, %v, %v; want revision 1 unchanged", p, changed, err)
	}
	if p, changed, err = s.Apply(ctx, "admin", doc(t, "a", "two")); err != nil || !changed || p.Revision != 2 {
		t.Errorf("new source = %+v, %v, %v; want revision 2", p, changed, err)
	}
	if _, _, err = s.Apply(ctx, "admin", doc(t, "b", "x")); err != nil {
		t.Fatal(err)
	}
	all, err := s.Policies(ctx)
	if err != nil || len(all) != 2 || all[0].Name != "a" || all[0].Revision != 2 || all[1].Name != "b" {
		t.Fatalf("Policies = %+v, %v", all, err)
	}

	if err := s.Delete(ctx, "admin", "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "admin", "a"); !errors.Is(err, policy.ErrNotFound) {
		t.Errorf("second Delete: %v; want ErrNotFound", err)
	}
	if _, err := s.Policy(ctx, "a"); !errors.Is(err, policy.ErrNotFound) {
		t.Errorf("Policy after delete: %v; want ErrNotFound", err)
	}
	if all, _ = s.Policies(ctx); len(all) != 1 || all[0].Name != "b" {
		t.Errorf("Policies after delete = %+v", all)
	}
	// Applying again after a delete continues the revisions.
	if p, _, err = s.Apply(ctx, "admin", doc(t, "a", "one")); err != nil || p.Revision != 4 {
		t.Errorf("re-apply = %+v, %v; want revision 4", p, err)
	}

	checkAudit(t, pool)
}

func checkAudit(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	entries, err := auditq.New(pool).Entries(t.Context(), "policy:a")
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	if len(actions) != 4 || actions[0] != "policy.apply" || actions[2] != "policy.delete" {
		t.Errorf("audit = %v; want apply, apply, delete, apply (the unchanged apply is not audited)", actions)
	}
}
