package api_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/edge/classify"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

func TestUsage(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	obs, _ := ids.Observe(t.Context(), []shared.Identity{{Project: "team-a/api", Build: "b1"}})
	b1 := obs[shared.Identity{Project: "team-a/api", Build: "b1"}]
	led := &fakeLedger{
		uses: []ledger.Use{{
			ProjectID: b1.ProjectID, Project: "team-a/api", Package: "pkg:npm/lodash", Version: "4.17.21",
			FirstSeen: t0, LastSeen: t0.Add(time.Hour), Builds: 2, LastBuild: &ledger.BuildRef{ID: b1.BuildID, Name: "b1"},
		}},
		build: ledger.BuildUsage{
			BuildRef: ledger.BuildRef{ID: b1.BuildID, Name: "b1"}, Versions: 1, FirstAt: t0, LastAt: t0,
			Components: []ledger.Component{{Package: "pkg:npm/lodash", Version: "4.17.21", Observed: true}, {Package: "pkg:npm/left-pad", Version: "1.3.0", Declared: true, Scopes: []string{"development"}}}, Declared: []ledger.DeclaredFile{{File: "package-lock.json", SHA256: "ab", Ecosystem: "npm", Parts: 1, PartsReceived: 1, DeclaredAt: t0}},
		},
	}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 5}, Identity: ids, Ledger: led,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	// A scoped npm package with a version, escaped as one path segment.
	scoped, err := classify.Package("npm", "@types/node")
	if err != nil {
		t.Fatal(err)
	}
	users := decode[gen.UsageList](t, send(t, h, http.MethodGet, "/v1/packages/"+url.PathEscape(scoped+"@20.1.0")+"/users?cursor=c1", ""), 200)
	if len(users.Items) != 1 || users.Items[0].Project.Path != "team-a/api" || users.Items[0].LastBuild.Id != "bld_"+b1.BuildID ||
		users.NextCursor == nil || *users.NextCursor != "next-users" {
		t.Errorf("users %+v", users)
	}
	decode[gen.UsageList](t, send(t, h, http.MethodGet, "/v1/packages/"+url.PathEscape("pkg:npm/lodash")+"/users", ""), 200)
	decode[gen.UsageList](t, send(t, h, http.MethodGet, "/v1/projects/team-a%2Fapi/usage", ""), 200)
	builds := decode[gen.BuildList](t, send(t, h, http.MethodGet, "/v1/projects/prj_"+b1.ProjectID+"/builds", ""), 200)
	if len(builds.Items) != 1 || builds.Items[0].Identity != "team-a/api~b1" || builds.Items[0].LastAt == nil {
		t.Errorf("builds %+v", builds)
	}
	for _, ref := range []string{"team-a%2Fapi~b1", "bld_" + b1.BuildID} {
		got := decode[gen.BuildDetail](t, send(t, h, http.MethodGet, "/v1/builds/"+ref, ""), 200)
		if got.Identity != "team-a/api~b1" || len(got.Components) != 1 || got.Components[0].Purl != "pkg:npm/lodash" ||
			got.Components[0].Declared == nil || *got.Components[0].Declared {
			t.Errorf("build %s: %+v", ref, got)
		}
		if got.DeclaredOnly == nil || len(*got.DeclaredOnly) != 1 || (*got.DeclaredOnly)[0].Purl != "pkg:npm/left-pad" ||
			(*got.DeclaredOnly)[0].Scopes == nil || got.DeclaredFiles == nil || len(*got.DeclaredFiles) != 1 {
			t.Errorf("build %s reconciled: declared only %+v, files %+v", ref, got.DeclaredOnly, got.DeclaredFiles)
		}
	}
	want := []string{
		"users " + scoped + " 20.1.0 c1", "users pkg:npm/lodash  ",
		"usage " + b1.ProjectID, "builds " + b1.ProjectID, "build " + b1.BuildID, "build " + b1.BuildID,
	}
	if diff := cmp.Diff(want, led.asked); diff != "" {
		t.Errorf("ledger calls (-want +got):\n%s", diff)
	}

	for name, tc := range map[string]struct {
		path   string
		status int
		slug   string
	}{
		"not a purl":       {"/v1/packages/lodash/users", 400, "bad-request"},
		"unknown project":  {"/v1/projects/nope/usage", 404, "not-found"},
		"unknown build":    {"/v1/builds/team-a%2Fapi~b9", 404, "not-found"},
		"unknown build ID": {"/v1/builds/bld_01J00000000000000000009999", 404, "not-found"},
		"bad build ref":    {"/v1/builds/team-a%2Fapi", 400, "bad-request"},
		"bad limit":        {"/v1/projects/team-a%2Fapi/builds?limit=0", 400, "bad-request"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			prob := decode[gen.Problem](t, send(t, h, http.MethodGet, tc.path, ""), tc.status)
			if prob.Type != api.ProblemBase+tc.slug {
				t.Errorf("problem %s %s, want %s", prob.Type, deref(prob.Detail), tc.slug)
			}
		})
	}
}
