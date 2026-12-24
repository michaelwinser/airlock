package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const approvalJSON = `{"id":"apr_01JG","purl":"pkg:npm/fresh@2.0.0","state":"STATE","rules":["org/approve-new"],"groups":["security"],
 "requested_by":"carol","reason":"urgent","opened_at":"2026-12-24T12:00:00Z"}`

func TestApprovalCommands(t *testing.T) {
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
		case r.URL.Path == "/v1/approvals" && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"items":[`+strings.Replace(approvalJSON, "STATE", "open", 1)+`]}`)
		case r.URL.Path == "/v1/approvals":
			_, _ = io.WriteString(w, strings.Replace(approvalJSON, "STATE", "open", 1))
		case r.URL.Path == "/v1/approvals:decide" && strings.Contains(string(b), `"approve"`):
			_, _ = io.WriteString(w, strings.Replace(approvalJSON, "STATE", "approved", 1))
		default:
			_, _ = io.WriteString(w, strings.Replace(approvalJSON, "STATE", "denied", 1))
		}
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}

	got := airlockctl(t, vars, "pending")
	if got.code != 0 || got.stdout != "VERSION              WANTED BY                        APPROVERS  OPENED                REQUEST\n"+
		"pkg:npm/fresh@2.0.0  org/approve-new, carol (urgent)  security   2026-12-24T12:00:00Z  apr_01JG\n" {
		t.Errorf("pending: %+v", got)
	}
	if got := airlockctl(t, vars, "approve", "pkg:npm/fresh@2.0.0"); got.code != 2 || !strings.Contains(got.stderr, "--as") {
		t.Errorf("approve without a name: %+v", got)
	}
	vars["AIRLOCK_AS"] = "alice"
	if got := airlockctl(t, vars, "approve", "pkg:npm/fresh@2.0.0"); got.code != 0 || got.stdout != "pkg:npm/fresh@2.0.0 approved by alice (apr_01JG)\n" {
		t.Errorf("approve: %+v", got)
	}
	if got := airlockctl(t, vars, "deny", "pkg:npm/fresh@2.0.0", "--as", "bob"); got.code != 2 || !strings.Contains(got.stderr, "--reason") {
		t.Errorf("deny without a reason: %+v", got)
	}
	if got := airlockctl(t, vars, "deny", "pkg:npm/fresh@2.0.0", "--as", "bob", "--reason", "typosquat"); got.code != 0 || !strings.Contains(got.stdout, "denied by bob") {
		t.Errorf("deny: %+v", got)
	}
	if got := airlockctl(t, vars, "request", "pkg:npm/fresh@2.0.0", "--reason", "urgent"); got.code != 0 || !strings.Contains(got.stdout, "is open\nApprovers see it") {
		t.Errorf("request: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"GET /v1/approvals?state=open&limit=500 ",
		`POST /v1/approvals:decide {"by":"alice","decision":"approve","purl":"pkg:npm/fresh@2.0.0"}`,
		`POST /v1/approvals:decide {"by":"bob","decision":"deny","purl":"pkg:npm/fresh@2.0.0","reason":"typosquat"}`,
		`POST /v1/approvals {"by":"alice","purl":"pkg:npm/fresh@2.0.0","reason":"urgent"}`,
	}
	if strings.Join(requests, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests:\n%s\nwant:\n%s", strings.Join(requests, "\n"), strings.Join(want, "\n"))
	}
}
