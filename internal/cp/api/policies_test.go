package api_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/policy/policytest"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

func TestPolicies(t *testing.T) {
	t.Parallel()
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 13}, Identity: &identitytest.Fake{},
		Policy: &policytest.Fake{Now: t0}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	body := func(src string) string {
		b, _ := json.Marshal(gen.PolicyApply{Source: src})
		return string(b)
	}
	const src = "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: cooldown, effect: require, require: {age: 3d}, mode: enforce}\n"

	got := decode[gen.PolicyApplied](t, send(t, h, http.MethodPut, "/v1/policies/org", body(src)), 200)
	if !got.Changed || got.Policy.Revision != 1 || got.Policy.AppliedBy != "admin" || got.Policy.FailMode != "closed" ||
		len(got.Policy.Rules) != 1 || got.Policy.Rules[0].Id != "org/cooldown" || got.Policy.Rules[0].Age == nil || *got.Policy.Rules[0].Age != "72h0m0s" {
		t.Errorf("apply: %+v", got)
	}
	if got := decode[gen.PolicyApplied](t, send(t, h, http.MethodPut, "/v1/policies/org", body(src)), 200); got.Changed {
		t.Errorf("same source again: changed")
	}
	if got := decode[gen.Policy](t, send(t, h, http.MethodGet, "/v1/policies/org", ""), 200); got.Source != src {
		t.Errorf("get: source %q", got.Source)
	}
	if got := decode[gen.PolicyList](t, send(t, h, http.MethodGet, "/v1/policies", ""), 200); len(got.Policies) != 1 {
		t.Errorf("list: %+v", got)
	}

	bad := "apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: a, effect: deny, when: 'pkg.nme == 1'}\n    - {name: b, effect: allow}\n"
	prob := decode[gen.Problem](t, send(t, h, http.MethodPut, "/v1/policies/org", body(bad)), 400)
	if prob.Type != api.ProblemBase+"bad-request" || prob.Errors == nil || len(*prob.Errors) != 2 ||
		!strings.Contains((*prob.Errors)[0], "org/a") || !strings.Contains((*prob.Errors)[1], "rule b: effect") || *prob.Detail != "the policy has 2 problems" {
		t.Errorf("invalid policy: %+v %v", prob, prob.Errors)
	}

	if w := send(t, h, http.MethodDelete, "/v1/policies/org", ""); w.Code != http.StatusNoContent {
		t.Errorf("delete: %d", w.Code)
	}
	for _, m := range []string{http.MethodDelete, http.MethodGet} {
		if prob := decode[gen.Problem](t, send(t, h, m, "/v1/policies/org", ""), 404); prob.Type != api.ProblemBase+"not-found" {
			t.Errorf("%s after delete: %s", m, prob.Type)
		}
	}
}

func TestDecisions(t *testing.T) {
	t.Parallel()
	d := policy.Decision{
		ID: "d_01JG0000000000000000000000", PURL: "pkg:npm/%40acme/evil@1.0.0", State: "denied", Shadow: "denied",
		Matches:   []rules.Match{{Rule: "starter/deny-malware", Mode: "enforce", Effect: "deny", Evidence: []string{"MAL-1"}}},
		CreatedAt: t0, UpdatedAt: t0,
	}
	events := []policy.DecisionEvent{
		{Seq: 1, ToState: "allowed", ToShadow: "allowed", Cause: "new version", At: t0},
		{Seq: 2, FromState: "allowed", ToState: "denied", FromShadow: "allowed", ToShadow: "denied", Matches: d.Matches, Cause: "advisories changed", At: t0},
	}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 14}, Identity: &identitytest.Fake{},
		Policy: &policytest.Fake{Decisions: []policytest.FakeDecision{{Decision: d, Events: events}}},
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	for _, path := range []string{"/v1/decisions/" + d.ID, "/v1/packages/" + url.PathEscape("pkg:npm/@acme/evil@1.0.0") + "/decision"} {
		got := decode[gen.DecisionDetail](t, send(t, h, http.MethodGet, path, ""), 200)
		if got.Decision.Id != d.ID || got.Decision.State != "denied" || len(got.Decision.Matches) != 1 ||
			len(got.History) != 2 || got.History[0].FromState != nil || *got.History[1].FromState != "allowed" {
			t.Errorf("%s: %+v", path, got)
		}
	}
	decode[gen.Problem](t, send(t, h, http.MethodGet, "/v1/decisions/d_nope", ""), 404)
	decode[gen.Problem](t, send(t, h, http.MethodGet, "/v1/packages/"+url.PathEscape("pkg:npm/other@1.0.0")+"/decision", ""), 404)
	if p := decode[gen.Problem](t, send(t, h, http.MethodGet, "/v1/packages/"+url.PathEscape("pkg:npm/evil")+"/decision", ""), 400); !strings.Contains(*p.Detail, "no version") {
		t.Errorf("versionless: %s", *p.Detail)
	}
}

func TestWhy(t *testing.T) {
	t.Parallel()
	d := policy.Decision{ID: "d_01JG0000000000000000000000", PURL: "pkg:npm/evil@1.0.0", State: "denied", Shadow: "denied", CreatedAt: t0, UpdatedAt: t0}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 14}, Identity: &identitytest.Fake{},
		Policy: &policytest.Fake{Whys: map[string]policy.Why{"pkg:npm/evil@1.0.0": {
			PURL: "pkg:npm/evil@1.0.0", Decision: &d, Revision: 31, RevisionAt: t0,
			History:  []policy.DecisionEvent{{Seq: 9, ToState: "denied", ToShadow: "denied", Cause: "new version", At: t0}},
			Cooldown: []policy.AgeRule{{Rule: "starter/cooldown", Mode: "enforce", Age: 72 * time.Hour}},
		}}},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	got := decode[gen.Why](t, send(t, h, http.MethodGet, "/v1/packages/"+url.PathEscape("pkg:npm/evil@1.0.0")+"/why", ""), 200)
	if got.Decision == nil || got.Decision.Id != d.ID || got.Snapshot == nil || got.Snapshot.Revision != 31 || len(got.History) != 1 ||
		len(got.Cooldown) != 1 || got.Cooldown[0].Age != "72h0m0s" {
		t.Errorf("why: %+v", got)
	}
	unseen := decode[gen.Why](t, send(t, h, http.MethodGet, "/v1/packages/"+url.PathEscape("pkg:npm/new@1.0.0")+"/why", ""), 200)
	if unseen.Decision != nil || unseen.Snapshot != nil || unseen.History == nil || unseen.Cooldown == nil {
		t.Errorf("unseen: %+v", unseen)
	}
}

// TestWhyCooldown: why says when a version leaves cooldown, from its
// publish time and the longest enforce age rule, or what lifted it.
func TestWhyCooldown(t *testing.T) {
	t.Parallel()
	pub := t0.Add(-24 * time.Hour)
	ages := []policy.AgeRule{
		{Rule: "org/cooldown", Mode: "enforce", Age: 72 * time.Hour},
		{Rule: "org/long", Mode: "monitor", Age: 30 * 24 * time.Hour}, // Monitor: does not hide.
	}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 21}, Identity: &identitytest.Fake{},
		Catalog: &fakeCatalog{published: map[string]time.Time{"pkg:npm/a@1.0.0": pub, "pkg:npm/b@1.0.0": pub, "pkg:npm/c@1.0.0": pub}},
		Policy: &policytest.Fake{Whys: map[string]policy.Why{
			"pkg:npm/a@1.0.0": {PURL: "pkg:npm/a@1.0.0", Cooldown: ages},
			"pkg:npm/b@1.0.0": {PURL: "pkg:npm/b@1.0.0", Cooldown: ages, Exempt: rules.Exemption{Approved: true}},
			"pkg:npm/c@1.0.0": {PURL: "pkg:npm/c@1.0.0", Cooldown: ages, Exempt: rules.Exemption{Waived: []string{"org/cooldown"}}},
			"pkg:npm/d@1.0.0": {PURL: "pkg:npm/d@1.0.0", Cooldown: ages},
		}},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	why := func(purl string) gen.Why {
		return decode[gen.Why](t, send(t, h, http.MethodGet, "/v1/packages/"+url.PathEscape(purl)+"/why", ""), 200)
	}
	if a := why("pkg:npm/a@1.0.0"); a.PublishedAt == nil || !a.PublishedAt.Equal(pub) || a.CooldownUntil == nil || !a.CooldownUntil.Equal(pub.Add(72*time.Hour)) || a.CooldownLifted != nil {
		t.Errorf("a: %+v", a)
	}
	if b := why("pkg:npm/b@1.0.0"); b.CooldownUntil != nil || b.CooldownLifted == nil || *b.CooldownLifted != gen.WhyCooldownLiftedApproved {
		t.Errorf("approved: %+v", b)
	}
	if c := why("pkg:npm/c@1.0.0"); c.CooldownUntil != nil || c.CooldownLifted == nil || *c.CooldownLifted != gen.WhyCooldownLiftedWaived {
		t.Errorf("waived: %+v", c)
	}
	if d := why("pkg:npm/d@1.0.0"); d.PublishedAt != nil || d.CooldownUntil != nil {
		t.Errorf("publish time unknown: %+v", d)
	}
}

type fakeDryRun struct{ got policy.Document }

func (f *fakeDryRun) DryRun(_ context.Context, doc policy.Document) (policy.DryRun, error) {
	f.got = doc
	return policy.DryRun{Policy: doc.Name, Versions: 3, Total: 1, Changes: []policy.Change{{
		PURL: "pkg:npm/evil@1.0.0", Before: rules.Outcome{State: "allowed", Shadow: "allowed"},
		After: rules.Outcome{State: "denied", Shadow: "denied", Matches: []rules.Match{{Rule: "p/x", Mode: "enforce", Effect: "deny", Evidence: []string{"MAL-1"}}}},
	}}}, nil
}

func TestDryRunPolicy(t *testing.T) {
	t.Parallel()
	dr := &fakeDryRun{}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 14}, Identity: &identitytest.Fake{},
		Policy: &policytest.Fake{}, DryRun: dr, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	src := `{"name":"cand","source":"apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: x, when: 'true', effect: deny, mode: enforce}\n"}`
	got := decode[gen.PolicyDryRun](t, send(t, h, http.MethodPost, "/v1/policies:dryRun", src), 200)
	if got.Policy != "cand" || got.Total != 1 || len(got.Changes) != 1 || got.Changes[0].After.State != "denied" || got.Changes[0].Projects == nil || dr.got.Name != "cand" {
		t.Errorf("dry run: %+v", got)
	}
	bad := `{"name":"cand","source":"apiVersion: airlock/v1\nkind: Policy\nspec:\n  rules:\n    - {name: x, when: 'nope(', effect: deny}\n"}`
	decode[gen.Problem](t, send(t, h, http.MethodPost, "/v1/policies:dryRun", bad), 400)
}
