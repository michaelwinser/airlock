package api_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"testing"

	"github.com/google/go-cmp/cmp"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

func TestAnomalies(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	proj, err := ids.CreateProject(t.Context(), "admin", "team-a/api")
	if err != nil {
		t.Fatal(err)
	}
	led := &fakeLedger{anomalies: []ledger.Anomaly{{
		ID: "01J00000000000000000000077", Kind: ledger.AnomalyNewNetwork, ProjectID: proj.ID, Project: proj.Path,
		Network: netip.MustParsePrefix("192.0.2.0/24"), SourceIP: netip.MustParseAddr("192.0.2.5"),
		Identity: "team-a/api~b2", At: t0, DetectedAt: t0,
	}}}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 6}, Identity: ids, Ledger: led,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	got := decode[gen.AnomalyList](t, send(t, h, http.MethodGet, "/v1/anomalies?cursor=c1", ""), 200)
	want := gen.AnomalyList{Items: []gen.Anomaly{{
		Id: "anm_01J00000000000000000000077", Kind: gen.NewNetwork,
		Project: gen.ProjectRefName{Id: "prj_" + proj.ID, Path: "team-a/api"},
		Network: "192.0.2.0/24", SourceIp: "192.0.2.5", Identity: "team-a/api~b2", At: t0, DetectedAt: t0,
	}}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("anomalies (-want +got):\n%s", diff)
	}
	decode[gen.AnomalyList](t, send(t, h, http.MethodGet, "/v1/anomalies?project=team-a%2Fapi", ""), 200)
	decode[gen.AnomalyList](t, send(t, h, http.MethodGet, "/v1/anomalies?project=prj_"+proj.ID, ""), 200)
	if diff := cmp.Diff([]string{"anomalies  c1", "anomalies " + proj.ID + " ", "anomalies " + proj.ID + " "}, led.asked); diff != "" {
		t.Errorf("ledger calls (-want +got):\n%s", diff)
	}
	if prob := decode[gen.Problem](t, send(t, h, http.MethodGet, "/v1/anomalies?project=nope", ""), 404); prob.Type != api.ProblemBase+"not-found" {
		t.Errorf("unknown project: %s", prob.Type)
	}
}
