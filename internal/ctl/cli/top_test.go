package cli_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/ctl/cli"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
)

func TestTopOnce(t *testing.T) {
	t.Parallel()
	reports := map[string]string{
		"usage-by-ecosystem": `[{"name":"project","type":"string"},{"name":"ecosystem","type":"string"},{"name":"packages","type":"integer"},{"name":"versions","type":"integer"}],
			"rows":[["team/a","npm",1,2],["team/a","pypi",1,1],["team/b","npm",1,1]]`,
		"exposure": `[{"name":"day","type":"date"},{"name":"open_findings","type":"integer"},{"name":"critical","type":"integer"},{"name":"high","type":"integer"},{"name":"projects","type":"integer"},{"name":"versions","type":"integer"}],
			"rows":[["2026-12-24",9,9,9,9,9],["2026-12-25",3,1,2,2,2]]`,
		"pending-age": `[{"name":"purl","type":"string"},{"name":"version","type":"string"},{"name":"pending_since","type":"time"}],
			"rows":[["pkg:pypi/six","1.17.0","2026-12-25T07:00:00Z"],["pkg:npm/x","2.0.0","2026-12-25T10:00:00Z"]]`,
		"blocked-fetches": `[{"name":"project","type":"string"},{"name":"purl","type":"string"},{"name":"version","type":"string"},{"name":"status","type":"integer"},{"name":"fetches","type":"integer"},{"name":"reason","type":"string"}],
			"rows":[["team/b","pkg:pypi/six","1.17.0",403,2,"pending approval or a requirement"],[null,"pkg:npm/x","2.0.0",401,1,"no valid identity"]]`,
	}
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/status" {
			_, _ = io.WriteString(w, `{"version":"v9","database":{"ok":true,"schema_version":35},"jobs":[{"kind":"vuln.sync","queued":1,"dead":0}],
				"edges":[{"name":"edge-1","last_seen_at":"2026-12-25T11:59:50Z"}]}`)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/v1/reports/")
		mu.Lock()
		asked = append(asked, name+"?"+r.URL.RawQuery)
		mu.Unlock()
		_, _ = io.WriteString(w, `{"name":"`+name+`","title":"t","description":"d","generated_at":"2026-12-25T12:00:00Z","columns":`+reports[name]+`}`)
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	var out, errb bytes.Buffer
	code := cli.Run([]string{"top", "--once"}, cli.Env{
		Stdout: &out, Stderr: &errb, Home: t.TempDir(), Clock: clocktest.New(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)),
		Lookup: func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
		Getwd:  func() (string, error) { return "/work", nil },
	})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	for _, want := range []string{
		"airlock top  " + srv.URL + " (version v9)  2026-12-25 12:00:00 UTC\n",
		"Database       ok, schema version 35\n",
		"Jobs           1 queued, 0 failed\n",
		"Edges          edge-1, last delivered 10s ago\n",
		"  Usage        2 project(s) used 4 version(s)\n",
		"  Exposure     3 open finding(s), 1 critical, 2 high, in 2 project(s)\n",
		"  Pending      2 waiting; oldest pkg:pypi/six@1.17.0, 5h ago\n",
		"  Blocked      3 fetch(es) refused\n",
		"  team/b   pkg:pypi/six@1.17.0  403     2        pending approval or a requirement\n",
		"  -        pkg:npm/x@2.0.0      401     1        no valid identity\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "Ctrl-C") {
		t.Errorf("--once drew for a terminal:\n%q", out.String())
	}
	if got := strings.Join(asked, " "); got != "usage-by-ecosystem?since=2026-12-25 exposure?since=2026-12-25 pending-age? blocked-fetches?since=2026-12-25" {
		t.Errorf("asked %s", got)
	}
}
