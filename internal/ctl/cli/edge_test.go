package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEdgeCommands(t *testing.T) {
	t.Parallel()
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.RequestURI()+" "+string(body))
		w.Header().Set("Content-Type", "application/json")
		const e = `{"id":"edg_01J00000000000000000000001","name":"edge-us-1","created_at":"2026-12-23T12:00:00Z"}`
		switch {
		case r.URL.Path == "/v1/edges" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, e+"\n")
		case r.URL.Path == "/v1/edges":
			_, _ = io.WriteString(w, `{"items":[`+e+`,{"id":"edg_2","name":"edge-eu-1","created_at":"2026-12-23T12:00:00Z","last_used_at":"2026-12-23T13:00:00Z"}]}`+"\n")
		case r.URL.Path == "/v1/edges/edge-us-1/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"tok_1","edge":"edge-us-1","token":"alk_edge_s3cret","created_at":"2026-12-23T12:00:00Z"}`+"\n")
		default:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"type":"x#not-found","title":"Not found","status":404,"detail":"edge not found"}`)
		}
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	file := filepath.Join(t.TempDir(), "secrets", "edge-token")

	for _, tc := range []struct {
		args                []string
		code                int
		stdout, stderr, req string
	}{
		{[]string{"edge", "create", "edge-us-1"}, 0, "Edge     edge-us-1\nID       edg_01J00000000000000000000001\nCreated  2026-12-23T12:00:00Z\nNext: airlockctl edge token edge-us-1\n", "", `POST /v1/edges {"name":"edge-us-1"}`},
		{[]string{"edge", "list"}, 0, "EDGE       ID                              CREATED               LAST SEEN\nedge-us-1  edg_01J00000000000000000000001  2026-12-23T12:00:00Z  never\nedge-eu-1  edg_2                           2026-12-23T12:00:00Z  2026-12-23T13:00:00Z\n", "", "GET /v1/edges?limit=100 "},
		{[]string{"edge", "token", "edge-us-1"}, 0, "alk_edge_s3cret\n", "not shown again", "POST /v1/edges/edge-us-1/tokens "},
		{[]string{"edge", "token", "edge-us-1", "--out", file}, 0, "", "wrote token tok_1 for edge edge-us-1 to " + file, "POST /v1/edges/edge-us-1/tokens "},
		{[]string{"edge", "token", "edge-nope"}, 1, "", "edge not found (HTTP 404)", "POST /v1/edges/edge-nope/tokens "},
	} {
		seen = nil
		got := airlockctl(t, vars, tc.args...)
		if got.code != tc.code || got.stdout != tc.stdout || !strings.Contains(got.stderr, tc.stderr) {
			t.Errorf("airlockctl %s: exit %d stdout %q stderr %q; want exit %d stdout %q stderr containing %q",
				strings.Join(tc.args, " "), got.code, got.stdout, got.stderr, tc.code, tc.stdout, tc.stderr)
		}
		if len(seen) != 1 || seen[0] != tc.req {
			t.Errorf("airlockctl %s sent %q, want %q", strings.Join(tc.args, " "), seen, tc.req)
		}
	}
	b, err := os.ReadFile(file)
	if err != nil || string(b) != "alk_edge_s3cret\n" {
		t.Errorf("token file %q (%v)", b, err)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("token file mode %v (%v), want 0600", fi.Mode().Perm(), err)
	}
	if got := airlockctl(t, vars, "edge", "token", "edge-us-1", "--out", file, "-o", "json"); got.code != 2 {
		t.Errorf("--out with -o json: exit %d, want 2", got.code)
	}
}
