package cli_test

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type edgeCall struct{ path, auth, body string }

// fakeEdge answers the build endpoints, recording each call.
func fakeEdge(t *testing.T) (map[string]string, *[]edgeCall) {
	t.Helper()
	var (
		mu    sync.Mutex
		calls []edgeCall
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, edgeCall{r.URL.RequestURI(), r.Header.Get("Authorization"), string(b)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.RawQuery, "package.json") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"airlock: package.json states version constraints; upload its lockfile instead (request r1)"}`)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"ecosystem":"npm","components":2,"skipped":1,"parts":1}`)
	}))
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"AIRLOCK_URL": srv.URL, "AIRLOCK_CA_FILE": ca,
		"GITHUB_REPOSITORY": "Acme/API", "GITHUB_RUN_ID": "77", "GITHUB_SHA": "abc123", "GITHUB_REF_NAME": "main",
		"GITHUB_SERVER_URL": "https://forge.example",
	}, &calls
}

func TestCIBeginEnd(t *testing.T) {
	t.Parallel()
	vars, calls := fakeEdge(t)
	got := airlockctl(t, vars, "ci", "begin")
	if got.code != 0 || !strings.Contains(got.stderr, "acme/api~run-77 started") || len(*calls) != 1 {
		t.Fatalf("begin: %+v, calls %+v", got, *calls)
	}
	c := (*calls)[0]
	var meta map[string]string
	if err := json.Unmarshal([]byte(c.body), &meta); err != nil || c.path != "/airlock/v1/build" || c.auth != "Bearer acme/api~run-77" ||
		meta["commit"] != "abc123" || meta["branch"] != "main" || meta["pipeline_url"] != "https://forge.example/Acme/API/actions/runs/77" ||
		meta["started_at"] == "" || meta["finished_at"] != "" {
		t.Errorf("begin sent %+v (%v)", c, meta)
	}

	lock := filepath.Join(t.TempDir(), "package-lock.json")
	if err := os.WriteFile(lock, []byte(`{"lockfileVersion":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	*calls = nil
	got = airlockctl(t, vars, "ci", "end", lock)
	if got.code != 0 || !strings.Contains(got.stderr, "2 npm components (1 entries") || len(*calls) != 2 {
		t.Fatalf("end: %+v, calls %+v", got, *calls)
	}
	if d := (*calls)[0]; d.path != "/airlock/v1/build/declared?file=package-lock.json" || d.body != `{"lockfileVersion":3}` {
		t.Errorf("end declared %+v", d)
	}
	if m := (*calls)[1]; m.path != "/airlock/v1/build" || !strings.Contains(m.body, "finished_at") || strings.Contains(m.body, "commit") {
		t.Errorf("end metadata %+v", m)
	}

	// The edge's refusal is shown as it says it.
	manifest := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(manifest, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := airlockctl(t, vars, "ci", "end", manifest); got.code == 0 || !strings.Contains(got.stderr, "upload its lockfile instead") {
		t.Errorf("manifest: %+v", got)
	}
	// A build is required.
	noRun := map[string]string{"AIRLOCK_URL": vars["AIRLOCK_URL"], "AIRLOCK_PROJECT": "p"}
	if got := airlockctl(t, noRun, "ci", "begin"); got.code != 2 || !strings.Contains(got.stderr, "no build") {
		t.Errorf("no build: %+v", got)
	}
}
