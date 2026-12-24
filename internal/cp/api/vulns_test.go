package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"testing"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

type fakeReports struct {
	filters []vuln.Filter
}

var report = vuln.Report{
	Finding: vuln.Finding{ID: "01J0000000000000000000000F", AdvisoryID: "GHSA-1", VersionID: 7, Package: "pkg:npm/lodash", Version: "4.17.20"},
	State:   vuln.StateOpen, FirstSeen: t0, FixedIn: "4.17.21",
	Advisory: vuln.AdvisorySummary{ID: "GHSA-1", Summary: "Prototype pollution", Severity: vuln.SeverityHigh},
}

func (f *fakeReports) Findings(_ context.Context, filter vuln.Filter, _ vuln.Page) ([]vuln.Report, string, error) {
	f.filters = append(f.filters, filter)
	return []vuln.Report{report}, "", nil
}

func (f *fakeReports) Advisory(_ context.Context, id string) (vuln.AdvisorySummary, []vuln.Report, bool, error) {
	if id != "GHSA-1" {
		return vuln.AdvisorySummary{}, nil, false, nil
	}
	return report.Advisory, []vuln.Report{report}, true, nil
}

func TestFindings(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	obs, _ := ids.Observe(t.Context(), []shared.Identity{{Project: "team-a/api", Build: "b1"}})
	b1 := obs[shared.Identity{Project: "team-a/api", Build: "b1"}]
	led := &fakeLedger{
		uses:  []ledger.Use{{ProjectID: b1.ProjectID, Project: "team-a/api", VersionID: 7, Package: "pkg:npm/lodash", Version: "4.17.20", FirstSeen: t0, LastSeen: t0, Builds: 1}},
		build: ledger.BuildUsage{BuildRef: ledger.BuildRef{ID: b1.BuildID, Name: "b1"}, Components: []ledger.Component{{VersionID: 9}}},
	}
	reps := &fakeReports{}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 11}, Identity: ids, Ledger: led, Reports: reps,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	got := decode[gen.FindingList](t, send(t, h, http.MethodGet, "/v1/findings?project=team-a%2Fapi&severity=high&state=all", ""), 200)
	if len(got.Items) != 1 || got.Items[0].Id != "fnd_"+report.ID || got.Items[0].Advisory.Severity != "high" || *got.Items[0].FixedIn != "4.17.21" {
		t.Errorf("findings %+v", got)
	}
	decode[gen.FindingList](t, send(t, h, http.MethodGet, "/v1/findings?build=team-a%2Fapi~b1", ""), 200)
	decode[gen.FindingList](t, send(t, h, http.MethodGet, "/v1/findings", ""), 200)
	want := []vuln.Filter{
		{Scoped: true, VersionIDs: []int64{7}, Severity: "high", States: []string{"open", "resolved"}},
		{Scoped: true, VersionIDs: []int64{9}},
		{},
	}
	if len(reps.filters) != 3 || !slices.EqualFunc(reps.filters, want, func(a, b vuln.Filter) bool {
		return a.Scoped == b.Scoped && slices.Equal(a.VersionIDs, b.VersionIDs) && a.Severity == b.Severity && slices.Equal(a.States, b.States)
	}) {
		t.Errorf("filters %+v", reps.filters)
	}
	for _, bad := range []string{"/v1/findings?project=x&package=pkg:npm/y", "/v1/findings?severity=extreme"} {
		if w := send(t, h, http.MethodGet, bad, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}

	adv := decode[gen.AdvisoryReport](t, send(t, h, http.MethodGet, "/v1/advisories/GHSA-1", ""), 200)
	if adv.Advisory.Id != "GHSA-1" || len(adv.Affected) != 1 || len(adv.Affected[0].Users) != 1 || adv.Affected[0].Users[0].Project.Path != "team-a/api" {
		t.Errorf("advisory %+v", adv)
	}
	if w := send(t, h, http.MethodGet, "/v1/advisories/GHSA-nope", ""); w.Code != http.StatusNotFound {
		t.Errorf("unknown advisory: %d", w.Code)
	}
}
