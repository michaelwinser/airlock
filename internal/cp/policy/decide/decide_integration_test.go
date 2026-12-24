//go:build integration

package decide_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	catalogstore "github.com/michaelwinser/airlock/internal/cp/catalog/store"
	identitystore "github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/decide"
	policystore "github.com/michaelwinser/airlock/internal/cp/policy/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

var t0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// advisories is a fake vuln module.
type advisories map[int64][]rules.Advisory

func (a advisories) OpenAdvisories(_ context.Context, ids []int64) (map[int64][]rules.Advisory, error) {
	out := map[int64][]rules.Advisory{}
	for _, id := range ids {
		if v, ok := a[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

const starter = `apiVersion: airlock/v1
kind: Policy
spec:
  rules:
    - name: deny-malware
      when: 'advisories.exists(a, a.id.startsWith("MAL-"))'
      effect: deny
      mode: enforce
    - name: deny-critical
      when: 'advisories.exists(a, a.severity == "critical")'
      effect: deny
    - name: admission-only
      effect: deny
      mode: enforce
      stage: admission
`

type env struct {
	t        *testing.T
	policies *policystore.Store
	decider  *decide.Decider
	ids      map[string]int64
}

func setup(t *testing.T, facts func(map[string]int64) advisories) *env {
	t.Helper()
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	gen := id.NewULID(clk)
	cat := catalogstore.New(pool, nil)
	got, err := cat.Record(t.Context(), []catalog.Seen{
		{Ecosystem: "npm", Package: "pkg:npm/evil", Version: "1.0.0", At: t0},
		{Ecosystem: "npm", Package: "pkg:npm/%40acme/ok", Version: "2.0.0", At: t0},
		{Ecosystem: "pypi", Package: "pkg:pypi/crit", Version: "3.0", At: t0},
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for k, v := range got {
		ids[k.Package+"@"+k.Version] = v
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	ps := policystore.New(pool, clk, identitystore.New(pool, clk, gen), gen, key)
	d := decide.New(decide.Options{
		Store: ps, Catalog: cat, Advisories: facts(ids), Queue: jobs.NewQueue(clk, gen), Clock: clk,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return &env{t: t, policies: ps, decider: d, ids: ids}
}

func (e *env) run(kind string, p decide.Payload) {
	e.t.Helper()
	raw, _ := json.Marshal(p)
	for _, k := range e.decider.Kinds() {
		if k.Name == kind {
			if err := k.Handle(e.t.Context(), jobs.Job{Kind: kind, Payload: raw, Attempt: 1}); err != nil {
				e.t.Fatal(err)
			}
			return
		}
	}
	e.t.Fatalf("no kind %s", kind)
}

func (e *env) decision(purl string) (policy.Decision, []policy.DecisionEvent) {
	e.t.Helper()
	d, events, err := e.policies.DecisionFor(e.t.Context(), purl)
	if err != nil {
		e.t.Fatal(err)
	}
	return d, events
}

func TestDecide(t *testing.T) {
	e := setup(t, func(ids map[string]int64) advisories {
		return advisories{
			ids["pkg:npm/evil@1.0.0"]: {{ID: "MAL-2026-1", Severity: "critical", Aliases: []string{}}},
			ids["pkg:pypi/crit@3.0"]:  {{ID: "GHSA-c", Severity: "critical", Aliases: []string{"CVE-2026-1"}}},
		}
	})
	ctx := t.Context()

	// With no policy, every version is allowed.
	e.run(decide.KindAll, decide.Payload{Cause: decide.CauseStartup})
	if d, ev := e.decision("pkg:npm/evil@1.0.0"); d.State != rules.Allowed || d.Shadow != rules.Allowed || len(ev) != 1 || ev[0].FromState != "" {
		t.Errorf("no policy: %+v %+v", d, ev)
	}

	doc, err := policy.ParseDocument("starter", starter)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.policies.Apply(ctx, "admin", doc); err != nil {
		t.Fatal(err)
	}
	e.run(decide.KindAll, decide.Payload{Cause: decide.CausePolicy})

	evil, events := e.decision("pkg:npm/evil@1.0.0")
	want := []rules.Match{
		{Rule: "starter/deny-malware", Mode: "enforce", Effect: "deny", Evidence: []string{"MAL-2026-1"}},
		{Rule: "starter/deny-critical", Mode: "monitor", Effect: "deny", Evidence: []string{"MAL-2026-1"}},
	}
	byVersion, err := e.policies.DecisionsByVersions(ctx, []int64{evil.VersionID, -1})
	if err != nil || len(byVersion) != 1 || byVersion[evil.VersionID].ID != evil.ID || !cmp.Equal(want, byVersion[evil.VersionID].Matches) {
		t.Errorf("DecisionsByVersions: %+v (%v), want just %s", byVersion, err, evil.ID)
	}
	if evil.State != rules.Denied || evil.Shadow != rules.Denied || !cmp.Equal(want, evil.Matches) {
		t.Errorf("malware: %+v", evil)
	}
	if len(events) != 2 || events[1].FromState != rules.Allowed || events[1].ToState != rules.Denied || events[1].Cause != decide.CausePolicy {
		t.Errorf("malware history: %+v", events)
	}
	if d, _ := e.decision("pkg:pypi/crit@3.0"); d.State != rules.Allowed || d.Shadow != rules.Denied {
		t.Errorf("critical (monitor): %+v; want allowed with a denied shadow", d)
	}
	if d, _ := e.decision("pkg:npm/%40acme/ok@2.0.0"); d.State != rules.Allowed || d.Shadow != rules.Allowed || len(d.Matches) != 0 {
		t.Errorf("clean, with an admission-only rule: %+v; want allowed", d)
	}

	// Deciding again with nothing changed records nothing.
	e.run(decide.KindVersions, decide.Payload{VersionIDs: []int64{evil.VersionID}, Cause: decide.CauseFindings})
	if _, ev := e.decision("pkg:npm/evil@1.0.0"); len(ev) != 2 {
		t.Errorf("unchanged: %d events, want 2", len(ev))
	}

	// By ID, as the 403 names it.
	byID, _, err := e.policies.Decision(ctx, evil.ID)
	if err != nil || byID.PURL != "pkg:npm/evil@1.0.0" {
		t.Errorf("Decision(%s) = %+v, %v", evil.ID, byID, err)
	}

	if err := e.policies.Delete(ctx, "admin", "starter"); err != nil {
		t.Fatal(err)
	}
	e.run(decide.KindAll, decide.Payload{Cause: decide.CausePolicy})
	if d, ev := e.decision("pkg:npm/evil@1.0.0"); d.State != rules.Allowed || len(ev) != 3 || d.ID != evil.ID {
		t.Errorf("after delete: %+v, %d events; want allowed again, same ID", d, len(ev))
	}
}

// users is a fake ledger.
type users map[string][]ledger.Use

func (u users) PackageUsers(_ context.Context, pkg, version string, _ ledger.Page) ([]ledger.Use, string, error) {
	return u[pkg+"@"+version], "", nil
}

// TestDryRun: a candidate's changes against the policies in force, with
// recent users, and nothing recorded.
func TestDryRun(t *testing.T) {
	e := setup(t, func(ids map[string]int64) advisories {
		return advisories{
			ids["pkg:npm/evil@1.0.0"]: {{ID: "MAL-2026-1", Severity: "critical", Aliases: []string{}}},
			ids["pkg:pypi/crit@3.0"]:  {{ID: "GHSA-c", Severity: "critical", Aliases: []string{}}},
		}
	})
	ctx := t.Context()
	doc, err := policy.ParseDocument("starter", starter)
	if err != nil {
		t.Fatal(err)
	}
	u := users{"pkg:npm/evil@1.0.0": {
		{Project: "team-a/api", LastSeen: t0.Add(-24 * time.Hour)},
		{Project: "old/app", LastSeen: t0.Add(-40 * 24 * time.Hour)},
	}}
	r, err := e.decider.DryRun(ctx, doc, u)
	if err != nil {
		t.Fatal(err)
	}
	if r.Versions != 3 || r.Total != 2 || len(r.Changes) != 2 || r.Truncated {
		t.Fatalf("dry run: %+v", r)
	}
	evil := r.Changes[0]
	if evil.PURL != "pkg:npm/evil@1.0.0" || evil.Before.State != rules.Allowed || evil.After.State != rules.Denied ||
		len(evil.Projects) != 1 || evil.Projects[0] != "team-a/api" {
		t.Errorf("evil: %+v", evil)
	}
	if crit := r.Changes[1]; crit.After.State != rules.Allowed || crit.After.Shadow != rules.Denied || len(crit.Projects) != 0 {
		t.Errorf("crit: %+v", crit)
	}
	if _, err := e.policies.Policy(ctx, "starter"); err == nil {
		t.Error("the dry run applied the policy")
	}

	// In force, the same document changes nothing; the candidate replaces
	// its namesake.
	if _, _, err := e.policies.Apply(ctx, "admin", doc); err != nil {
		t.Fatal(err)
	}
	if r, err := e.decider.DryRun(ctx, doc, u); err != nil || r.Total != 0 {
		t.Errorf("the policy in force, again: %+v, %v", r, err)
	}
	empty, err := policy.ParseDocument("starter", "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules: []\n")
	if err != nil {
		t.Fatal(err)
	}
	if r, err := e.decider.DryRun(ctx, empty, nil); err != nil || r.Total != 2 || r.Changes[0].After.State != rules.Allowed {
		t.Errorf("replacing it with no rules: %+v, %v", r, err)
	}
}
