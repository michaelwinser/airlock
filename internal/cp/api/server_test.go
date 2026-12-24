package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-cmp/cmp"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

const token = "0123456789abcdef0123456789abcdef"

type fakeDB struct {
	version int64
	err     error
}

func (f fakeDB) SchemaVersion(context.Context) (int64, error) { return f.version, f.err }

func handler(db api.Database) http.Handler {
	return api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: db, Identity: &identitytest.Fake{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

type fakeJobs []jobs.Count

func (f fakeJobs) Counts(context.Context) ([]jobs.Count, error) { return f, nil }

func TestStatusJobs(t *testing.T) {
	t.Parallel()
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 9}, Identity: &identitytest.Fake{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Jobs: fakeJobs{{Kind: "vuln.sync", Queued: 1, Dead: 2}},
	})
	w := do(t, h, http.MethodGet, "/v1/status", "Bearer "+token)
	var got gen.Status
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(&[]gen.JobStatus{{Kind: "vuln.sync", Queued: 1, Dead: 2}}, got.Jobs); diff != "" {
		t.Errorf("jobs (-want +got):\n%s", diff)
	}
}

func handlerWith(ids *identitytest.Fake) http.Handler {
	return api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 2}, Identity: ids,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func do(t *testing.T, h http.Handler, method, path, authz string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestStatus(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		db   fakeDB
		want gen.Status
	}{
		"database up": {fakeDB{version: 3}, gen.Status{
			Version: "v-test", Database: gen.DatabaseStatus{Ok: true, SchemaVersion: 3},
			Edges: &[]gen.EdgeStatus{}, Ledger: &gen.LedgerStatus{},
		}},
		"database down": {fakeDB{err: errors.New("connection refused")}, gen.Status{
			Version: "v-test", Database: gen.DatabaseStatus{Ok: false}, Ledger: &gen.LedgerStatus{},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := do(t, handler(tc.db), http.MethodGet, "/v1/status", "Bearer "+token)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			var got gen.Status
			if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("status (-want +got):\n%s", diff)
			}
		})
	}
}

func TestProblems(t *testing.T) {
	t.Parallel()
	h := handler(fakeDB{version: 1})
	for name, tc := range map[string]struct {
		method, path, authz string
		status              int
		slug                string
	}{
		"no token":          {http.MethodGet, "/v1/status", "", 401, "unauthorized"},
		"wrong token":       {http.MethodGet, "/v1/status", "Bearer " + token + "x", 401, "unauthorized"},
		"wrong scheme":      {http.MethodGet, "/v1/status", "Basic " + token, 401, "unauthorized"},
		"lowercase scheme":  {http.MethodGet, "/v1/nope", "bearer " + token, 404, "not-found"},
		"unknown endpoint":  {http.MethodGet, "/v1/nope", "Bearer " + token, 404, "not-found"},
		"unknown, no token": {http.MethodGet, "/v1/nope", "", 401, "unauthorized"},
		"wrong method":      {http.MethodPost, "/v1/status", "Bearer " + token, 404, "not-found"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := do(t, h, tc.method, tc.path, tc.authz)
			if w.Code != tc.status || w.Header().Get("Content-Type") != "application/problem+json" {
				t.Fatalf("status %d content type %q, want %d problem", w.Code, w.Header().Get("Content-Type"), tc.status)
			}
			var p gen.Problem
			if err := json.NewDecoder(w.Body).Decode(&p); err != nil {
				t.Fatal(err)
			}
			if p.Type != api.ProblemBase+tc.slug || p.Status != tc.status || p.Title == "" || p.Detail == nil {
				t.Errorf("problem %+v", p)
			}
			if tc.status == 401 && w.Header().Get("WWW-Authenticate") == "" {
				t.Error("401 without WWW-Authenticate")
			}
		})
	}
}
