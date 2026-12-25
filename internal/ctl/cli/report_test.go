package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReportCommand(t *testing.T) {
	t.Parallel()
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/reports" {
			_, _ = io.WriteString(w, `{"items":[{"name":"pending-age","title":"Pending queue age","description":"Waiting.","params":[]},
				{"name":"exposure","title":"Exposure over time","description":"Per day.","params":["project","since","until"]}]}`)
			return
		}
		query = r.URL.Path + "?" + r.URL.RawQuery
		_, _ = io.WriteString(w, `{"name":"version-drift","title":"Version drift","description":"d","generated_at":"2026-12-25T12:00:00Z",
			"since":"2026-09-27","until":"2026-12-25","project":"team/a",
			"columns":[{"name":"purl","type":"string"},{"name":"versions","type":"list"},{"name":"latest_known","type":"string"},{"name":"projects","type":"integer"}],
			"rows":[["pkg:npm/x",["1.0.0","1.1.0"],"",2]]}`)
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	if got := airlockctl(t, vars, "report"); got.code != 0 || !strings.Contains(got.stdout, "pending-age: Pending queue age (no flags)") ||
		!strings.Contains(got.stdout, "exposure: Exposure over time (--project, --since, --until)") {
		t.Errorf("list: %+v", got)
	}
	got := airlockctl(t, vars, "report", "version-drift", "--project", "team/a")
	want := "Version drift, team/a, 2026-09-27 to 2026-12-25\n" +
		"PURL       VERSIONS      LATEST_KNOWN  PROJECTS\n" +
		"pkg:npm/x  1.0.0, 1.1.0  -             2\n"
	if got.code != 0 || got.stdout != want {
		t.Errorf("report:\n%s\nwant:\n%s", got.stdout, want)
	}
	if query != "/v1/reports/version-drift?project=team%2Fa" {
		t.Errorf("asked %q", query)
	}
}
