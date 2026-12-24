package api_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/policy/policytest"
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
