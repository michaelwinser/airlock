package cli_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const policyJSON = `{"name":"starter","revision":2,"source":"SRC","fail_mode":"closed","applied_by":"admin","applied_at":"2026-12-24T12:00:00Z",
 "rules":[{"id":"starter/deny-malware","when":"advisories.exists(a, a.id.startsWith(\"MAL-\"))","effect":"deny","mode":"enforce","stages":["admission","continuous"]},
          {"id":"starter/cooldown","when":"","effect":"require","mode":"enforce","stages":["admission","continuous"],"age":"72h0m0s"}]}`

func TestPolicyCommands(t *testing.T) {
	t.Parallel()
	var (
		mu       sync.Mutex
		requests []string
	)
	applied := "apiVersion: airlock/v1\nkind: Policy\nmetadata: {name: starter}\nspec:\n  failMode: closed\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path+" "+string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && strings.Contains(string(b), "bad"):
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"type":"x","title":"Invalid request","status":400,"detail":"the policy has 2 problems","errors":["rule a: one","rule b: two"]}`)
		case r.Method == http.MethodPut:
			_, _ = io.WriteString(w, `{"changed":true,"policy":`+policyJSON+`}`)
		case r.Method == http.MethodDelete:
			w.WriteHeader(204)
		case r.URL.Path == "/v1/policies":
			_, _ = io.WriteString(w, `{"policies":[`+policyJSON+`]}`)
		case r.URL.Path == "/v1/policies/starter":
			src, _ := json.Marshal(applied)
			_, _ = io.WriteString(w, strings.Replace(policyJSON, `"SRC"`, string(src), 1))
		default:
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"type":"x","title":"Not found","status":404}`)
		}
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	dir := t.TempDir()
	file := filepath.Join(dir, "p.yaml")
	edited := strings.Replace(applied, "closed", "open", 1)
	if err := os.WriteFile(file, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	got := airlockctl(t, vars, "policy", "apply", file)
	if got.code != 0 || !strings.Contains(got.stdout, "policy starter applied (revision 2)") ||
		!strings.Contains(got.stdout, "starter/cooldown") || !strings.Contains(got.stdout, "require age 3d") {
		t.Errorf("apply: exit %d %q %q", got.code, got.stdout, got.stderr)
	}
	if !strings.HasPrefix(requests[0], "PUT /v1/policies/starter ") || !strings.Contains(requests[0], "failMode: open") {
		t.Errorf("apply sent %q", requests[0])
	}
	if got := airlockctl(t, vars, "policy", "list"); got.code != 0 || !strings.Contains(got.stdout, "starter  2         2      closed") {
		t.Errorf("list: exit %d %q %q", got.code, got.stdout, got.stderr)
	}
	if got := airlockctl(t, vars, "policy", "get", "starter"); got.code != 0 || got.stdout != applied {
		t.Errorf("get: exit %d %q", got.code, got.stdout)
	}
	got = airlockctl(t, vars, "policy", "diff", file)
	if got.code != 0 || !strings.Contains(got.stdout, "-   failMode: closed\n+   failMode: open\n") || !strings.Contains(got.stdout, "  kind: Policy\n") {
		t.Errorf("diff: exit %d %q %q", got.code, got.stdout, got.stderr)
	}
	if got := airlockctl(t, vars, "policy", "delete", "starter"); got.code != 0 || got.stdout != "policy starter deleted\n" {
		t.Errorf("delete: exit %d %q %q", got.code, got.stdout, got.stderr)
	}

	bad := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(bad, []byte("metadata: {name: bad}\n"), 0o600)
	if got := airlockctl(t, vars, "policy", "apply", bad); got.code == 0 || !strings.Contains(got.stderr, "the policy has 2 problems\n  - rule a: one\n  - rule b: two") {
		t.Errorf("invalid: exit %d %q", got.code, got.stderr)
	}
	noname := filepath.Join(dir, "noname.yaml")
	_ = os.WriteFile(noname, []byte("kind: Policy\n"), 0o600)
	if got := airlockctl(t, vars, "policy", "apply", noname); got.code != 2 || !strings.Contains(got.stderr, "--name") {
		t.Errorf("no name: exit %d %q", got.code, got.stderr)
	}
}
