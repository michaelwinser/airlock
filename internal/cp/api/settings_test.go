package api_test

import (
	"net/http"
	"testing"

	"github.com/google/go-cmp/cmp"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
)

func TestSettings(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	h := handlerWith(ids)
	if got := decode[gen.Settings](t, send(t, h, http.MethodGet, "/v1/settings", ""), 200); got.Identity.RequireRegisteredProject || got.UpdatedAt != nil {
		t.Errorf("defaults: %+v", got)
	}
	got := decode[gen.Settings](t, send(t, h, http.MethodPatch, "/v1/settings", `{"identity":{"require_registered_project":true}}`), 200)
	want := gen.Settings{Identity: gen.IdentitySettings{RequireRegisteredProject: true}, UpdatedAt: &t0}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("after PATCH (-want +got):\n%s", diff)
	}
	if got := decode[gen.Settings](t, send(t, h, http.MethodPatch, "/v1/settings", `{}`), 200); !got.Identity.RequireRegisteredProject {
		t.Errorf("an empty PATCH changed the settings: %+v", got)
	}
	if diff := cmp.Diff([]string{"admin"}, ids.Actors); diff != "" {
		t.Errorf("audited actors (-want +got):\n%s", diff)
	}
	prob := decode[gen.Problem](t, send(t, h, http.MethodPatch, "/v1/settings", `{"identity":{"require_registered_projects":true}}`), 400)
	if prob.Type != api.ProblemBase+"bad-request" {
		t.Errorf("a misspelled setting: %s, want bad-request", prob.Type)
	}
}
