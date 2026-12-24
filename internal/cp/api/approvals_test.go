package api_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/policy/policytest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

func TestApprovals(t *testing.T) {
	t.Parallel()
	cat := &fakeCatalog{}
	pol := &policytest.Fake{Now: t0}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 19}, Identity: &identitytest.Fake{},
		Policy: pol, Catalog: cat, Clock: clocktest.New(t0), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	// Asking puts the version in the catalog, in its spelling, and opens a request.
	asked := decode[gen.ApprovalRequest](t, send(t, h, http.MethodPost, "/v1/approvals", `{"purl":"pkg:pypi/Crit_Pkg@2.0","by":"carol","reason":"urgent"}`), 200)
	if asked.Purl != "pkg:pypi/crit-pkg@2.0" || asked.State != gen.ApprovalRequestStateOpen || asked.RequestedBy == nil || *asked.RequestedBy != "carol" {
		t.Errorf("ask: %+v", asked)
	}
	if len(cat.seen) != 1 || cat.seen[0].Package != "pkg:pypi/crit-pkg" || cat.seen[0].Ecosystem != "pypi" || !cat.seen[0].At.Equal(t0) {
		t.Errorf("catalog: %+v", cat.seen)
	}
	for body, want := range map[string]string{
		`{"purl":"pkg:pypi/crit-pkg","by":"a","reason":"r"}`:    "no version",
		`{"purl":"pkg:maven/a/b@1","by":"a","reason":"r"}`:      "governs",
		`{"purl":"lodash","by":"a","reason":"r"}`:               "not a package URL",
		`{"purl":"pkg:npm/a@1","by":"a","reason":"r","x":true}`: "unknown field",
	} {
		w := send(t, h, http.MethodPost, "/v1/approvals", body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("ask %s: %d %s", body, w.Code, w.Body)
		}
	}

	list := decode[gen.ApprovalList](t, send(t, h, http.MethodGet, "/v1/approvals", ""), 200)
	if len(list.Items) != 1 || list.Items[0].Id != asked.Id {
		t.Errorf("list: %+v", list)
	}
	got := decode[gen.ApprovalRequest](t, send(t, h, http.MethodPost, "/v1/approvals:decide", `{"purl":"pkg:pypi/crit-pkg@2.0","decision":"approve","by":"alice"}`), 200)
	if got.State != gen.ApprovalRequestStateApproved || got.DecidedBy == nil || *got.DecidedBy != "alice" || got.DecidedAt == nil {
		t.Errorf("approve: %+v", got)
	}
	if got := decode[gen.ApprovalList](t, send(t, h, http.MethodGet, "/v1/approvals?state=approved", ""), 200); len(got.Items) != 1 {
		t.Errorf("approved list: %+v", got)
	}
	w := send(t, h, http.MethodPost, "/v1/approvals:decide", `{"purl":"pkg:npm/none@1.0.0","decision":"approve","by":"alice"}`)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "ask for it first") {
		t.Errorf("approve without a request: %d %s", w.Code, w.Body)
	}
	for _, key := range []string{asked.Id, url.PathEscape("pkg:pypi/crit-pkg@2.0")} {
		if got := decode[gen.ApprovalRequest](t, send(t, h, http.MethodGet, "/v1/approvals/"+key, ""), 200); got.Id != asked.Id {
			t.Errorf("get %s: %+v", key, got)
		}
	}
}
