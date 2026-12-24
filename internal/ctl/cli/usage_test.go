package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLedgerCommands(t *testing.T) {
	t.Parallel()
	var seen []string
	const use = `{"project":{"id":"prj_1","path":"team-a/api"},"purl":"pkg:npm/lodash","version":"4.17.21",
		"first_seen":"2026-12-23T12:00:00Z","last_seen":"2026-12-23T13:00:00Z","build_count":2,"last_build":{"id":"bld_1","name":"b2"}}`
	const build = `{"id":"bld_1","name":"b2","identity":"team-a/api~b2","project":{"id":"prj_1","path":"team-a/api"},"versions":1,
		"first_at":"2026-12-23T12:00:00Z","last_at":"2026-12-23T13:00:00Z"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/anomalies" && r.URL.Query().Get("project") == "quiet":
			_, _ = io.WriteString(w, `{"items":[]}`)
		case r.URL.Path == "/v1/anomalies":
			_, _ = io.WriteString(w, `{"items":[{"id":"anm_1","kind":"new_network","project":{"id":"prj_1","path":"team-a/api"},
				"network":"192.0.2.0/24","source_ip":"192.0.2.5","identity":"team-a/api~b2",
				"at":"2026-12-23T12:00:00Z","detected_at":"2026-12-23T12:00:01Z"}],"next_cursor":"n2"}`)
		case strings.Contains(r.URL.RawPath, "nobody"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		case strings.HasSuffix(r.URL.Path, "/users"):
			_, _ = io.WriteString(w, `{"items":[`+use+`],"next_cursor":"n1"}`)
		case strings.HasSuffix(r.URL.Path, "/usage"):
			_, _ = io.WriteString(w, `{"items":[`+use+`]}`)
		case strings.HasSuffix(r.URL.Path, "/builds"):
			_, _ = io.WriteString(w, `{"items":[`+build+`}]}`)
		default:
			_, _ = io.WriteString(w, build+`,"components":[{"purl":"pkg:npm/lodash","version":"4.17.21"}]}`)
		}
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	for _, tc := range []struct {
		args        []string
		stdout, req string
	}{
		{
			[]string{"package", "users", "pkg:npm/@types/node@20.1.0"},
			"PROJECT     VERSION  BUILDS  LAST BUILD  FIRST SEEN            LAST SEEN\n" +
				"team-a/api  4.17.21  2       b2          2026-12-23T12:00:00Z  2026-12-23T13:00:00Z\n" +
				"More: airlockctl package users pkg:npm/@types/node@20.1.0 --cursor n1\n",
			"/v1/packages/pkg:npm%2F@types%2Fnode@20.1.0/users?limit=100",
		},
		{[]string{"package", "users", "pkg:npm/nobody"}, "No project has fetched pkg:npm/nobody through Airlock.\n", "/v1/packages/pkg:npm%2Fnobody/users?limit=100"},
		{
			[]string{"usage", "team-a/api", "--limit", "5"},
			"PACKAGE         VERSION  BUILDS  LAST BUILD  LAST SEEN\npkg:npm/lodash  4.17.21  2       b2          2026-12-23T13:00:00Z\n",
			"/v1/projects/team-a%2Fapi/usage?limit=5",
		},
		{
			[]string{"build", "list", "team-a/api"},
			"BUILD  ID     VERSIONS  FIRST FETCH           LAST FETCH\nb2     bld_1  1         2026-12-23T12:00:00Z  2026-12-23T13:00:00Z\n",
			"/v1/projects/team-a%2Fapi/builds?limit=100",
		},
		{
			[]string{"build", "show", "team-a/api~b2"},
			"Build    team-a/api~b2\nID       bld_1\nProject  team-a/api (prj_1)\nFetched  1 version, 2026-12-23T12:00:00Z to 2026-12-23T13:00:00Z\n\n" +
				"PACKAGE         VERSION\npkg:npm/lodash  4.17.21\n",
			"/v1/builds/team-a%2Fapi~b2",
		},
	} {
		seen = nil
		got := airlockctl(t, vars, tc.args...)
		if got.code != 0 || got.stdout != tc.stdout {
			t.Errorf("airlockctl %s: exit %d stderr %q\nstdout:\n%s\nwant:\n%s", strings.Join(tc.args, " "), got.code, got.stderr, got.stdout, tc.stdout)
		}
		if len(seen) != 1 || seen[0] != tc.req {
			t.Errorf("airlockctl %s requested %q, want %q", strings.Join(tc.args, " "), seen, tc.req)
		}
	}
}

// TestBuildShowReconciled: build show with metadata and a declared file
// says which versions were declared, fetched, or both (FR-3.5).
func TestBuildShowReconciled(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"bld_1","name":"b2","identity":"team-a/api~b2","project":{"id":"prj_1","path":"team-a/api"},"versions":2,
			"first_at":"2026-12-23T12:00:00Z","last_at":"2026-12-23T13:00:00Z",
			"metadata":{"commit":"abc123","branch":"main","started_at":"2026-12-23T11:59:00Z","finished_at":"2026-12-23T13:01:00Z"},
			"components":[{"purl":"pkg:npm/lodash","version":"4.17.21","declared":true},{"purl":"pkg:npm/typescript","version":"5.0.0","declared":false}],
			"declared_only":[{"purl":"pkg:npm/left-pad","version":"1.3.0","declared":true}],
			"declared_files":[{"file":"package-lock.json","sha256":"0123456789abcdef0123","ecosystem":"npm","bytes":10,"parts":1,"parts_received":1,"declared_at":"2026-12-23T12:30:00Z"}]}`)
	}))
	t.Cleanup(srv.Close)
	got := airlockctl(t, map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}, "build", "show", "team-a/api~b2")
	want := "Build    team-a/api~b2\nID       bld_1\nProject  team-a/api (prj_1)\nFetched  2 versions, 2026-12-23T12:00:00Z to 2026-12-23T13:00:00Z\n" +
		"Commit   abc123\nBranch   main\nRan      2026-12-23T11:59:00Z to 2026-12-23T13:01:00Z\n" +
		"Declared package-lock.json (npm, sha256 0123456789ab…, 2026-12-23T12:30:00Z)\n\n" +
		"PACKAGE             VERSION  RECONCILED\n" +
		"pkg:npm/lodash      4.17.21  fetched, declared\n" +
		"pkg:npm/typescript  5.0.0    fetched, not declared\n" +
		"pkg:npm/left-pad    1.3.0    declared, not fetched through Airlock\n" +
		"\n1 declared but not fetched through Airlock: served from a client cache, or fetched around Airlock. (A go.sum also lists modules a build never downloads.)\n" +
		"\n1 fetched but not declared: tooling the build fetched, or an incomplete lockfile.\n"
	if got.code != 0 || got.stdout != want {
		t.Errorf("exit %d stderr %q\nstdout:\n%s\nwant:\n%s", got.code, got.stderr, got.stdout, want)
	}
}
