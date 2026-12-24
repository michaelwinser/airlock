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

const vexJSON = `{"id":"vex_01JG","advisory":"CVE-1","purl":"pkg:npm/left-pad","versions":"1.3.0","status":"not_affected",
 "justification":"vulnerable_code_not_in_execute_path","detail":"","author":"alice","source":"manual","created_at":"2026-12-24T12:00:00Z","state":"STATE"}`

func TestVEXCommands(t *testing.T) {
	t.Parallel()
	var (
		mu       sync.Mutex
		requests []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.String()+" "+string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"items":[`+strings.Replace(vexJSON, "STATE", "active", 1)+`]}`)
		case strings.HasSuffix(r.URL.Path, "/revoke"):
			_, _ = io.WriteString(w, strings.Replace(vexJSON, "STATE", "revoked", 1))
		default:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, strings.Replace(vexJSON, "STATE", "active", 1))
		}
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken, "AIRLOCK_AS": "alice"}
	run := func(args ...string) run {
		var out, errb bytes.Buffer
		code := cli.Run(args, cli.Env{
			Stdout: &out, Stderr: &errb, Home: t.TempDir(), Clock: clocktest.New(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)),
			Lookup: func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
			Getwd:  func() (string, error) { return "/work", nil },
		})
		return struct {
			code           int
			stdout, stderr string
		}{code, out.String(), errb.String()}
	}
	if got := run("vex", "add", "CVE-1", "pkg:npm/left-pad@1.3.0", "--status", "not_affected", "--justification", "vulnerable_code_not_in_execute_path"); got.code != 0 ||
		got.stdout != "vex_01JG: CVE-1 is not_affected in pkg:npm/left-pad@1.3.0\n" {
		t.Errorf("add: %+v", got)
	}
	if got := run("vex", "add", "CVE-1", "pkg:npm/left-pad"); got.code != 2 || !strings.Contains(got.stderr, "--status") {
		t.Errorf("no status: %+v", got)
	}
	if got := run("vex", "list", "--package", "pkg:npm/left-pad"); got.code != 0 ||
		!strings.Contains(got.stdout, "vex_01JG  CVE-1     pkg:npm/left-pad@1.3.0  not_affected  active  alice  2026-12-24T12:00:00Z  vulnerable_code_not_in_execute_path") {
		t.Errorf("list: %+v", got)
	}
	if got := run("vex", "revoke", "vex_01JG"); got.code != 0 || got.stdout != "vex_01JG revoked by alice\n" {
		t.Errorf("revoke: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{
		`POST /v1/vex {"advisory":"CVE-1","by":"alice","justification":"vulnerable_code_not_in_execute_path","purl":"pkg:npm/left-pad@1.3.0","status":"not_affected"}`,
		"GET /v1/vex?all=false&package=pkg%3Anpm%2Fleft-pad ",
		`POST /v1/vex/vex_01JG/revoke {"by":"alice"}`,
	}
	if strings.Join(requests, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests:\n%s\nwant:\n%s", strings.Join(requests, "\n"), strings.Join(want, "\n"))
	}
}
