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

func TestDecisionShow(t *testing.T) {
	t.Parallel()
	const detail = `{"decision":{"id":"d_01JG","purl":"pkg:npm/evil@1.0.0","state":"allowed","shadow_state":"denied",
	  "matches":[{"rule":"starter/deny-critical","mode":"monitor","effect":"deny","evidence":["GHSA-c"]}],
	  "created_at":"2026-12-24T12:00:00Z","updated_at":"2026-12-24T12:05:00Z"},
	 "history":[{"to_state":"allowed","to_shadow_state":"allowed","matches":[],"cause":"new version","at":"2026-12-24T12:00:00Z"},
	            {"from_state":"allowed","to_state":"allowed","from_shadow_state":"allowed","to_shadow_state":"denied","matches":[],"cause":"advisories changed","at":"2026-12-24T12:05:00Z"}]}`
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, detail)
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	want := "pkg:npm/evil@1.0.0  ALLOWED  (monitor rules would make it denied)\n" +
		"decision d_01JG, last changed 2026-12-24T12:05:00Z\n\n" +
		"RULE                   MODE     EFFECT  EVIDENCE\nstarter/deny-critical  monitor  deny    GHSA-c\n\n" +
		"HISTORY\n2026-12-24T12:00:00Z  created allowed" + strings.Repeat(" ", len("allowed, rules changed; monitor allowed -> denied")-len("created allowed")+2) + "(new version)\n" +
		"2026-12-24T12:05:00Z  allowed, rules changed; monitor allowed -> denied  (advisories changed)\n"
	for _, arg := range []string{"d_01JG", "pkg:npm/evil@1.0.0"} {
		if got := airlockctl(t, vars, "decision", "show", arg); got.code != 0 || got.stdout != want {
			t.Errorf("show %s: exit %d\n%s\nwant\n%s", arg, got.code, got.stdout, want)
		}
	}
	if paths[0] != "/v1/decisions/d_01JG" || paths[1] != "/v1/packages/pkg:npm%2Fevil@1.0.0/decision" {
		t.Errorf("paths %v", paths)
	}
}

func TestWhy(t *testing.T) {
	t.Parallel()
	answers := map[string]string{
		"/v1/packages/pkg:npm%2Fevil@1.0.0/why": `{"purl":"pkg:npm/evil@1.0.0",
		  "decision":{"id":"d_01JG","purl":"pkg:npm/evil@1.0.0","state":"denied","shadow_state":"denied",
		    "matches":[{"rule":"starter/deny-malware","mode":"enforce","effect":"deny","evidence":["MAL-1"]}],
		    "created_at":"2026-12-24T12:00:00Z","updated_at":"2026-12-24T12:00:00Z"},
		  "history":[{"to_state":"denied","to_shadow_state":"denied","matches":[],"cause":"new version","at":"2026-12-24T12:00:00Z"}],
		  "snapshot":{"revision":31,"issued_at":"2026-12-24T12:00:02Z"},
		  "cooldown":[{"rule":"starter/cooldown","mode":"enforce","age":"72h0m0s"}]}`,
		"/v1/packages/pkg:npm%2Fnew@1.0.0/why": `{"purl":"pkg:npm/new@1.0.0","history":[],"cooldown":[]}`,
		"/v1/packages/pkg:npm%2Fyoung@1.0.0/why": `{"purl":"pkg:npm/young@1.0.0","history":[],
		  "cooldown":[{"rule":"org/cooldown","mode":"enforce","age":"72h0m0s"}],
		  "published_at":"2098-12-29T00:00:00Z","cooldown_until":"2099-01-01T00:00:00Z"}`,
		"/v1/packages/pkg:npm%2Fold@1.0.0/why": `{"purl":"pkg:npm/old@1.0.0","history":[],
		  "cooldown":[{"rule":"org/cooldown","mode":"enforce","age":"72h0m0s"}],
		  "published_at":"2026-01-01T00:00:00Z","cooldown_until":"2026-01-04T00:00:00Z"}`,
		"/v1/packages/pkg:npm%2Fok@1.0.0/why": `{"purl":"pkg:npm/ok@1.0.0","history":[],
		  "cooldown":[{"rule":"org/cooldown","mode":"enforce","age":"72h0m0s"}],
		  "published_at":"2098-12-29T00:00:00Z","cooldown_lifted":"approved"}`,
		"/v1/packages/pkg:npm%2Funknown@1.0.0/why": `{"purl":"pkg:npm/unknown@1.0.0","history":[],
		  "cooldown":[{"rule":"org/cooldown","mode":"enforce","age":"72h0m0s"}]}`,
		"/v1/packages/pkg:npm%2Fmal@1.0.0/why": `{"purl":"pkg:npm/mal@1.0.0","history":[],"cooldown":[],"scans":[
		  {"id":"01JG2","purl":"pkg:npm/mal@1.0.0","scanner":"clamav","outcome":"fail","reason":"Eicar-Test-Signature FOUND",
		   "findings":[{"severity":"critical","title":"Eicar-Test-Signature"}],"edge_id":"01E","at":"2026-12-24T12:00:01Z"},
		  {"id":"01JG1","purl":"pkg:npm/mal@1.0.0","scanner":"other","outcome":"pass","reason":"","findings":[],"edge_id":"01E","at":"2026-12-24T12:00:00Z"}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answers[r.URL.EscapedPath()])
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	got := airlockctl(t, vars, "why", "pkg:npm/evil@1.0.0")
	for _, want := range []string{
		"pkg:npm/evil@1.0.0  DENIED\ndecision d_01JG",
		"starter/deny-malware  enforce  deny    MAL-1",
		"Edges enforce this from snapshot revision 31 (issued 2026-12-24T12:00:02Z).",
		"COOLDOWN\nRULE              MODE     AGE\nstarter/cooldown  enforce  72h0m0s\n",
	} {
		if got.code != 0 || !strings.Contains(got.stdout, want) {
			t.Errorf("why: exit %d, want %q in\n%s", got.code, want, got.stdout)
		}
	}
	if got := airlockctl(t, vars, "why", "pkg:npm/new@1.0.0"); got.code != 0 || !strings.Contains(got.stdout, "has no decision") || strings.Contains(got.stdout, "COOLDOWN") {
		t.Errorf("unseen: %d\n%s", got.code, got.stdout)
	}
	for purl, want := range map[string]string{
		"pkg:npm/young@1.0.0":   "Published 2098-12-29T00:00:00Z.\nIn cooldown until 2099-01-01T00:00:00Z (in ",
		"pkg:npm/old@1.0.0":     "Published 2026-01-01T00:00:00Z.\nOut of cooldown since 2026-01-04T00:00:00Z.\n",
		"pkg:npm/ok@1.0.0":      "Cooldown is lifted: an approver approved this version.\n",
		"pkg:npm/unknown@1.0.0": "The publish time is not known yet",
		"pkg:npm/mal@1.0.0": "SCANS (newest first)\nAT                    SCANNER  OUTCOME  REASON\n" +
			"2026-12-24T12:00:01Z  clamav   fail     Eicar-Test-Signature FOUND\n" +
			"                                        - critical Eicar-Test-Signature\n" +
			"2026-12-24T12:00:00Z  other    pass     -\n" +
			"Its artifact is refused: the latest verdict of clamav refused it.",
	} {
		if got := airlockctl(t, vars, "why", purl); got.code != 0 || !strings.Contains(got.stdout, want) {
			t.Errorf("why %s: exit %d, want %q in\n%s", purl, got.code, want, got.stdout)
		}
	}
	if got := airlockctl(t, vars, "why", "pkg:npm/young@1.0.0"); !strings.Contains(got.stdout, "airlockctl request pkg:npm/young@1.0.0 --reason") {
		t.Errorf("why young: no next step in\n%s", got.stdout)
	}
}

func TestPolicyDryRun(t *testing.T) {
	t.Parallel()
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"policy":"starter","versions":12,"total":2,"truncated":false,"changes":[
		  {"purl":"pkg:npm/evil@1.0.0","before":{"state":"allowed","shadow_state":"allowed","matches":[]},
		   "after":{"state":"denied","shadow_state":"denied","matches":[{"rule":"starter/deny-malware","mode":"enforce","effect":"deny","evidence":["MAL-1"]}]},
		   "projects":["team-a/api","team-b/web"]},
		  {"purl":"pkg:pypi/crit@2.0","before":{"state":"allowed","shadow_state":"allowed","matches":[]},
		   "after":{"state":"allowed","shadow_state":"denied","matches":[{"rule":"starter/deny-critical","mode":"monitor","effect":"deny","evidence":["GHSA-1"]}]},
		   "projects":[]}]}`)
	}))
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(path, []byte("apiVersion: airlock/v1\nkind: Policy\nmetadata:\n  name: starter\nspec:\n  rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := airlockctl(t, map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}, "policy", "dry-run", path)
	want := "policy starter would change 2 of 12 catalog versions\n\n" +
		"VERSION             NOW      AFTER                      RULES                            PROJECTS (30 DAYS)\n" +
		"pkg:npm/evil@1.0.0  allowed  denied                     starter/deny-malware (enforce)   team-a/api, team-b/web\n" +
		"pkg:pypi/crit@2.0   allowed  allowed (monitor: denied)  starter/deny-critical (monitor)  -\n"
	if got.code != 0 || got.stdout != want || !strings.Contains(body, `"name":"starter"`) {
		t.Errorf("dry-run: exit %d\n%s\nwant\n%s\nbody %s", got.code, got.stdout, want, body)
	}
}
