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

const waiverJSON = `{"id":"w_01JG","purl":"pkg:npm/left-pad@1.3.0","rules":["org/deny-critical"],"reason":"not reachable","created_by":"alice",
 "created_at":"2026-12-24T12:00:00Z","expires_at":"2027-01-23T12:00:00Z","state":"STATE"}`

func TestWaiverCommands(t *testing.T) {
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
			_, _ = io.WriteString(w, `{"items":[`+strings.Replace(waiverJSON, "STATE", "active", 1)+`]}`)
		case strings.HasSuffix(r.URL.Path, "/revoke"):
			_, _ = io.WriteString(w, strings.Replace(waiverJSON, "STATE", "revoked", 1))
		default:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, strings.Replace(waiverJSON, "STATE", "active", 1))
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
	if got := run("waiver", "add", "pkg:npm/left-pad@1.3.0", "--rule", "org/deny-critical", "--expires", "30d", "--reason", "not reachable"); got.code != 0 ||
		got.stdout != "w_01JG waives org/deny-critical for pkg:npm/left-pad@1.3.0 until 2027-01-23T12:00:00Z\n" {
		t.Errorf("add: %+v", got)
	}
	if got := run("waiver", "add", "pkg:npm/left-pad", "--rule", "r", "--expires", "2027-03-31", "--reason", "x"); got.code != 0 {
		t.Errorf("add with a date: %+v", got)
	}
	if got := run("waiver", "add", "pkg:npm/left-pad", "--rule", "r", "--expires", "soon", "--reason", "x"); got.code != 2 || !strings.Contains(got.stderr, "--expires") {
		t.Errorf("bad expiry: %+v", got)
	}
	if got := run("waiver", "add", "pkg:npm/left-pad", "--expires", "1d", "--reason", "x"); got.code != 2 {
		t.Errorf("no rule: %+v", got)
	}
	if got := run("waiver", "list"); got.code != 0 || !strings.Contains(got.stdout, "w_01JG  pkg:npm/left-pad@1.3.0  org/deny-critical  active  2027-01-23T12:00:00Z  alice  not reachable") {
		t.Errorf("list: %+v", got)
	}
	if got := run("waiver", "revoke", "w_01JG"); got.code != 0 || got.stdout != "w_01JG revoked by alice\n" {
		t.Errorf("revoke: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{
		`POST /v1/waivers {"by":"alice","expires_at":"2027-01-23T12:00:00Z","purl":"pkg:npm/left-pad@1.3.0","reason":"not reachable","rules":["org/deny-critical"]}`,
		`POST /v1/waivers {"by":"alice","expires_at":"2027-03-31T23:59:59Z","purl":"pkg:npm/left-pad","reason":"x","rules":["r"]}`,
		"GET /v1/waivers?all=false ",
		`POST /v1/waivers/w_01JG/revoke {"by":"alice"}`,
	}
	if strings.Join(requests, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests:\n%s\nwant:\n%s", strings.Join(requests, "\n"), strings.Join(want, "\n"))
	}
}
