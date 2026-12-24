package api_test

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy/policytest"
	"github.com/michaelwinser/airlock/internal/cp/sbom"
	"github.com/michaelwinser/airlock/internal/cp/sbom/export"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

func TestSBOM(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	obs, _ := ids.Observe(t.Context(), []shared.Identity{{Project: "team-a/api", Build: "b1"}})
	b1 := obs[shared.Identity{Project: "team-a/api", Build: "b1"}]
	led := &fakeLedger{build: ledger.BuildUsage{
		BuildRef: ledger.BuildRef{ID: b1.BuildID, Name: "b1"}, Versions: 1, FirstAt: t0, LastAt: t0,
		Components: []ledger.Component{{VersionID: 7, Package: "pkg:npm/lodash", Version: "4.17.21", FirstAt: t0, Observed: true}},
	}}
	_ = ids.SetBuildMetadata(t.Context(), shared.Identity{Project: "team-a/api", Build: "b1"}, identity.BuildMetadata{Branch: "main"}, t0)
	clk := clocktest.New(t0)
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 5}, Identity: ids, Ledger: led,
		SBOM: export.New(export.Options{Ledger: led, Decisions: &policytest.Fake{}, Clock: clk, IDs: id.NewULID(clk), Tool: "airlock-test"}),
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	for path, want := range map[string]string{
		"/v1/builds/team-a%2Fapi~b1/sbom":                                         sbom.ContentTypeCycloneDX,
		"/v1/builds/bld_" + b1.BuildID + "/sbom?format=spdx":                      sbom.ContentTypeSPDX,
		"/v1/projects/team-a%2Fapi/sbom?since=2026-12-01&until=2026-12-24":        sbom.ContentTypeCycloneDX,
		"/v1/projects/prj_" + b1.ProjectID + "/sbom?format=spdx&since=2026-12-01": sbom.ContentTypeSPDX,
		"/v1/projects/team-a%2Fapi/sbom?branch=main":                              sbom.ContentTypeCycloneDX,
	} {
		w := send(t, h, http.MethodGet, path, "")
		if w.Code != 200 || w.Header().Get("Content-Type") != want || !strings.Contains(w.Body.String(), "pkg:npm/lodash@4.17.21") ||
			!strings.Contains(w.Body.String(), "airlock:decision") {
			t.Errorf("%s: %d %s %.200s", path, w.Code, w.Header().Get("Content-Type"), w.Body)
		}
	}
	if asked := strings.Join(led.asked, ","); !strings.Contains(asked, "components "+b1.ProjectID+" 2026-12-01 2026-12-24") ||
		!strings.Contains(asked, "build "+b1.BuildID) {
		t.Errorf("ledger asked %v", led.asked)
	}
	for path, code := range map[string]int{
		"/v1/builds/team-a%2Fapi~b1/sbom?format=xml":                       400,
		"/v1/projects/team-a%2Fapi/sbom?since=2026-12-24&until=2026-12-01": 400,
		"/v1/builds/team-a%2Fapi~b9/sbom":                                  404,
		"/v1/projects/team-b%2Fnone/sbom":                                  404,
		"/v1/projects/team-a%2Fapi/sbom?branch=nope":                       404,
		"/v1/projects/team-a%2Fapi/sbom?branch=main&since=2026-12-01":      400,
	} {
		if w := send(t, h, http.MethodGet, path, ""); w.Code != code {
			t.Errorf("%s: %d, want %d: %s", path, w.Code, code, w.Body)
		}
	}
}
