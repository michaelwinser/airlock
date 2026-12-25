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

const testToken = "0123456789abcdef0123456789abcdef"

// fakeCP answers /v1/status with body and status, after checking the token.
func fakeCP(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"x#unauthorized","title":"Missing or invalid API token","status":401,"detail":"send a token"}`))
			return
		}
		if r.URL.Path != "/v1/status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestStatus(t *testing.T) {
	t.Parallel()
	const body = `{"version":"v1.2.3","database":{"ok":true,"schema_version":4}}` + "\n"
	srv := fakeCP(t, http.StatusOK, body)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}

	got := airlockctl(t, vars, "status")
	if got.code != 0 {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	for _, want := range []string{srv.URL, "version v1.2.3", "Database       ok, schema version 4"} {
		if !strings.Contains(got.stdout, want) {
			t.Errorf("stdout %q lacks %q", got.stdout, want)
		}
	}
	if got := airlockctl(t, vars, "status", "-o", "json"); got.code != 0 || got.stdout != body {
		t.Errorf("json: exit %d, stdout %q; want the API's body unmodified", got.code, got.stdout)
	}
	down := fakeCP(t, http.StatusOK, `{"version":"v1","database":{"ok":false,"schema_version":0}}`)
	if got := airlockctl(t, map[string]string{"AIRLOCK_SERVER": down.URL, "AIRLOCK_TOKEN": testToken}, "status"); !strings.Contains(got.stdout, "UNREACHABLE") {
		t.Errorf("database down: %q", got.stdout)
	}
}

func TestStatusErrors(t *testing.T) {
	t.Parallel()
	srv := fakeCP(t, http.StatusOK, `{}`)
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		vars   map[string]string
		args   []string
		code   int
		stderr string
	}{
		"no server":       {map[string]string{"AIRLOCK_TOKEN": testToken}, nil, 2, "pass --server or set AIRLOCK_SERVER"},
		"no token":        {map[string]string{"AIRLOCK_SERVER": srv.URL}, nil, 2, "no API token"},
		"plain http":      {map[string]string{"AIRLOCK_TOKEN": testToken}, []string{"--server", "http://cp.example"}, 2, "use https"},
		"path":            {map[string]string{"AIRLOCK_TOKEN": testToken}, []string{"--server", "https://cp.example/v1"}, 2, "no path"},
		"bad output":      {map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}, []string{"-o", "yaml"}, 2, "use text or json"},
		"bad CA file":     {map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken, "AIRLOCK_CA_FILE": ca}, nil, 1, "holds no PEM certificates"},
		"wrong token":     {map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": "wrong"}, nil, 1, "Missing or invalid API token: send a token; check AIRLOCK_TOKEN or --token (HTTP 401)"},
		"unreachable":     {map[string]string{"AIRLOCK_SERVER": "http://127.0.0.1:1", "AIRLOCK_TOKEN": testToken}, nil, 1, "cannot reach the control plane"},
		"token flag wins": {map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": "wrong"}, []string{"--token", testToken}, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := airlockctl(t, tc.vars, append([]string{"status"}, tc.args...)...)
			if got.code != tc.code || !strings.Contains(got.stderr, tc.stderr) {
				t.Errorf("exit %d, stderr %q; want %d and %q", got.code, got.stderr, tc.code, tc.stderr)
			}
			if strings.Contains(got.stderr, testToken) {
				t.Errorf("stderr reveals the token: %q", got.stderr)
			}
		})
	}
}

func TestStatusDetail(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"version":"v1","database":{"ok":true,"schema_version":5},
			"ledger":{"retention":{"hot_days":90,"archive_days":0,"daily_days":0,"builds_days":0,"summary_days":0}},
			"jobs":[{"kind":"vuln.sync","queued":1,"dead":2},{"kind":"vuln.match","queued":3,"dead":0}],
			"vuln":{"advisories":12,"feeds":[{"ecosystem":"npm","synced_at":"2026-12-23T12:00:00Z"},{"ecosystem":"PyPI","last_error":"osv: GET …: 503"}]},
			"edges":[{"name":"edge-us-1","last_seen_at":"2026-12-23T12:00:00Z"},{"name":"edge-eu-1"}]}`)
	}))
	t.Cleanup(srv.Close)
	got := airlockctl(t, map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}, "status")
	want := "Retention      hot 90d, archive forever, daily forever, builds forever, summary forever (older months move to the archive: airlockctl ledger archive)\n" +
		"Jobs           4 queued, 2 failed (vuln.sync 2; see the control plane's log)\n" +
		"Advisories     12 from OSV\n" +
		"               npm synced 2026-12-23T12:00:00Z\n" +
		"               PyPI not synced yet; last attempt FAILED: osv: GET …: 503\n" +
		"Edges          edge-us-1, last delivered 2026-12-23T12:00:00Z\n" +
		"               edge-eu-1, never delivered events\n"
	if got.code != 0 || !strings.HasSuffix(got.stdout, want) {
		t.Errorf("stdout:\n%s\nwant suffix:\n%s", got.stdout, want)
	}
}
