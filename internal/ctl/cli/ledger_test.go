package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLedgerArchiveCommands(t *testing.T) {
	t.Parallel()
	var (
		body  atomic.Value
		reads atomic.Int32
	)
	const archived = `{"retention":{"hot_days":60,"archive_days":0,"daily_days":0,"builds_days":0,"summary_days":0},"months":[
		{"month":"2026-09","rows":1234,"bytes":5678,"sha256":"0123456789abcdef","archived_at":"2026-11-01T00:00:00Z"STATE}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			body.Store(r.URL.Path + " " + string(b))
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{"month":"2026-09","rows":1234,"bytes":5678,"sha256":"0123456789abcdef","archived_at":"2026-11-01T00:00:00Z",
				"rehydrated":{"state":"queued","table":"ledger.rehydrated_2026_09","requested_by":"admin","requested_at":"2026-12-25T00:00:00Z","expires_at":"2026-12-28T00:00:00Z"}}`)
			return
		}
		state := ""
		if reads.Add(1) > 2 {
			state = `,"rehydrated":{"state":"ready","rows":1234,"table":"ledger.rehydrated_2026_09","requested_by":"admin","requested_at":"2026-12-25T00:00:00Z","expires_at":"2026-12-28T00:00:00Z"}`
		}
		_, _ = io.WriteString(w, strings.Replace(archived, "STATE", state, 1))
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	if got := airlockctl(t, vars, "ledger", "retention"); got.code != 0 || !strings.Contains(got.stdout, "hot      60d") || !strings.Contains(got.stdout, "1 month(s) archived") {
		t.Errorf("retention: %+v", got)
	}
	if got := airlockctl(t, vars, "ledger", "archive"); got.code != 0 || !strings.Contains(got.stdout, "2026-09  1234  5678   2026-11-01T00:00:00Z  0123456789ab  -") {
		t.Errorf("archive: %+v", got)
	}
	got := airlockctl(t, vars, "ledger", "rehydrate", "2026-09", "--ttl", "3d", "--wait")
	if got.code != 0 || got.stdout != "2026-09: ledger.rehydrated_2026_09 (1234 rows, until 2026-12-28)\n" {
		t.Errorf("rehydrate: %+v", got)
	}
	if b, _ := body.Load().(string); b != `/v1/ledger/archive/2026-09/rehydrate {"ttl_days":3}` {
		t.Errorf("sent %q", b)
	}
	if got := airlockctl(t, vars, "ledger", "rehydrate", "2026-09", "--ttl", "12h"); got.code != 2 {
		t.Errorf("--ttl 12h: %+v", got)
	}
}
