package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeProjects answers the project endpoints with canned bodies and
// records the requests it saw.
type fakeProjects struct {
	seen []string
}

func (f *fakeProjects) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.seen = append(f.seen, r.Method+" "+r.URL.RequestURI()+" "+string(body))
		w.Header().Set("Content-Type", "application/json")
		const p = `{"id":"prj_01J00000000000000000000001","path":"team-a/api","created_at":"2026-12-23T12:00:00Z","registered_at":"2026-12-23T12:00:00Z"}`
		const observed = `{"id":"prj_2","path":"team-b/web","created_at":"2026-12-23T11:00:00Z"}`
		switch {
		case r.Method == http.MethodPost && strings.Contains(string(body), `"taken"`):
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"type":"x#conflict","title":"Already exists","status":409,"detail":"the project already exists"}`)
		case r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, p+"\n")
		case r.URL.Path == "/v1/projects" && r.URL.Query().Get("cursor") == "":
			_, _ = io.WriteString(w, `{"items":[`+p+`,`+observed+`],"next_cursor":"Yg"}`+"\n")
		case r.URL.Path == "/v1/projects":
			_, _ = io.WriteString(w, `{"items":[]}`+"\n")
		default:
			_, _ = io.WriteString(w, p+"\n")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestProjectCommands(t *testing.T) {
	t.Parallel()
	f := &fakeProjects{}
	srv := f.server(t)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	for _, tc := range []struct {
		args     []string
		code     int
		out, req string
	}{
		{[]string{"project", "create", "team-a/api"}, 0, "Project     team-a/api\nID          prj_01J00000000000000000000001\nCreated     2026-12-23T12:00:00Z\nRegistered  2026-12-23T12:00:00Z\n", `POST /v1/projects {"path":"team-a/api"}`},
		{[]string{"project", "create", "taken"}, 1, "", `POST /v1/projects {"path":"taken"}`},
		{[]string{"project", "show", "team-a/api"}, 0, "Project     team-a/api", "GET /v1/projects/team-a%2Fapi "},
		{[]string{"project", "show", "prj_01J00000000000000000000001", "-o", "json"}, 0, `{"id":"prj_01J00000000000000000000001"`, "GET /v1/projects/prj_01J00000000000000000000001 "},
		{[]string{"project", "list", "--limit", "1"}, 0, "PROJECT     ID                              CREATED               REGISTERED\nteam-a/api  prj_01J00000000000000000000001  2026-12-23T12:00:00Z  2026-12-23T12:00:00Z\nteam-b/web  prj_2                           2026-12-23T11:00:00Z  no\nMore: airlockctl project list --cursor Yg\n", "GET /v1/projects?limit=1 "},
		{[]string{"project", "list", "--cursor", "Yg"}, 0, "No projects.\n", "GET /v1/projects?cursor=Yg&limit=100 "},
		{[]string{"project", "list", "-o", "json"}, 0, `{"items":[{"id":"prj_`, "GET /v1/projects?limit=100 "},
	} {
		f.seen = nil
		got := airlockctl(t, vars, tc.args...)
		if got.code != tc.code || !strings.HasPrefix(got.stdout, tc.out) {
			t.Errorf("airlockctl %s: exit %d stdout %q stderr %q; want exit %d stdout %q",
				strings.Join(tc.args, " "), got.code, got.stdout, got.stderr, tc.code, tc.out)
		}
		if len(f.seen) != 1 || f.seen[0] != tc.req {
			t.Errorf("airlockctl %s sent %q, want %q", strings.Join(tc.args, " "), f.seen, tc.req)
		}
	}
	if got := airlockctl(t, vars, "project", "create", "taken"); !strings.Contains(got.stderr, "Already exists: the project already exists (HTTP 409)") {
		t.Errorf("conflict stderr %q", got.stderr)
	}
	if got := airlockctl(t, vars, "project", "create"); got.code != 2 {
		t.Errorf("create with no path: exit %d, want 2", got.code)
	}
}
