package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"gopkg.in/yaml.v3"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func send(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder, status int) T {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
	}
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestProjects(t *testing.T) {
	t.Parallel()
	ids := &identitytest.Fake{Now: t0}
	h := handlerWith(ids)

	p := decode[gen.Project](t, send(t, h, http.MethodPost, "/v1/projects", `{"path":"team-a/payments-api"}`), 201)
	want := gen.Project{Id: "prj_01J00000000000000000000001", Path: "team-a/payments-api", CreatedAt: t0, RegisteredAt: &t0}
	if diff := cmp.Diff(want, p); diff != "" {
		t.Errorf("created (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"admin"}, ids.Actors); diff != "" {
		t.Errorf("audited actors (-want +got):\n%s", diff)
	}
	for _, path := range []string{"/v1/projects/" + p.Id, "/v1/projects/team-a%2Fpayments-api"} {
		if got := decode[gen.Project](t, send(t, h, http.MethodGet, path, ""), 200); !cmp.Equal(got, want) {
			t.Errorf("GET %s = %+v", path, got)
		}
	}

	for name, tc := range map[string]struct {
		method, path, body string
		status             int
		slug, detail       string
	}{
		"duplicate":     {http.MethodPost, "/v1/projects", `{"path":"team-a/payments-api"}`, 409, "conflict", `project "team-a/payments-api" is already registered`},
		"invalid path":  {http.MethodPost, "/v1/projects", `{"path":"a~b"}`, 400, "bad-request", "invalid project path"},
		"unknown field": {http.MethodPost, "/v1/projects", `{"path":"x","owner":"me"}`, 400, "bad-request", `unknown field "owner"`},
		"not JSON":      {http.MethodPost, "/v1/projects", `{`, 400, "bad-request", "invalid JSON body"},
		"too large":     {http.MethodPost, "/v1/projects", `{"path":"` + strings.Repeat("a", 2<<20) + `"}`, 400, "bad-request", "larger than"},
		"unknown":       {http.MethodGet, "/v1/projects/nope", "", 404, "not-found", "project not found"},
		"unknown ID":    {http.MethodGet, "/v1/projects/prj_01J00000000000000000000099", "", 404, "not-found", "project not found"},
		"bad cursor":    {http.MethodGet, "/v1/projects?cursor=***", "", 400, "bad-request", "cursor"},
		"limit too big": {http.MethodGet, "/v1/projects?limit=501", "", 400, "bad-request", "limit"},
		"limit not int": {http.MethodGet, "/v1/projects?limit=x", "", 400, "bad-request", "limit"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			prob := decode[gen.Problem](t, send(t, h, tc.method, tc.path, tc.body), tc.status)
			if prob.Type != api.ProblemBase+tc.slug || prob.Detail == nil || !strings.Contains(*prob.Detail, tc.detail) {
				t.Errorf("problem %s %v, want %s with %q", prob.Type, deref(prob.Detail), tc.slug, tc.detail)
			}
		})
	}
}

func TestProjectsPaginate(t *testing.T) {
	t.Parallel()
	h := handlerWith(&identitytest.Fake{Now: t0})
	for _, path := range []string{"c", "a", "e", "b", "d"} {
		send(t, h, http.MethodPost, "/v1/projects", `{"path":"`+path+`"}`)
	}
	var got []string
	url := "/v1/projects?limit=2"
	for pages := 0; ; pages++ {
		page := decode[gen.ProjectList](t, send(t, h, http.MethodGet, url, ""), 200)
		for _, p := range page.Items {
			got = append(got, p.Path)
		}
		if page.NextCursor == nil {
			if pages != 2 {
				t.Errorf("%d pages, want 3", pages+1)
			}
			break
		}
		url = "/v1/projects?limit=2&cursor=" + *page.NextCursor
	}
	if diff := cmp.Diff([]string{"a", "b", "c", "d", "e"}, got); diff != "" {
		t.Errorf("paths (-want +got):\n%s", diff)
	}
	empty := decode[gen.ProjectList](t, send(t, handlerWith(&identitytest.Fake{}), http.MethodGet, "/v1/projects", ""), 200)
	if empty.Items == nil || len(empty.Items) != 0 || empty.NextCursor != nil {
		t.Errorf("empty list %+v, want items: []", empty)
	}
}

// TestStrictBodies: every operation in the spec that takes a body is
// decoded strictly, so an unknown field is refused.
func TestStrictBodies(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"` // methods, and path-level parameters
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	h := handlerWith(&identitytest.Fake{Now: t0})
	for path, ops := range spec.Paths {
		for method, node := range ops {
			var op struct {
				RequestBody any `yaml:"requestBody"`
			}
			if method == "parameters" {
				continue
			}
			if err := node.Decode(&op); err != nil {
				t.Fatal(err)
			}
			if op.RequestBody == nil || api.LenientBody(strings.ToUpper(method)+" "+path) {
				continue
			}
			w := send(t, h, strings.ToUpper(method), path, `{"airlock_unknown_field":1}`)
			if w.Code != 400 || !strings.Contains(w.Body.String(), "unknown field") {
				t.Errorf("%s %s accepted an unknown field (status %d): add it to strictBodies", method, path, w.Code)
			}
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}
