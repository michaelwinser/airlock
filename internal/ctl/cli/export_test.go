package cli_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// TestExportCreateDownload: --download waits for the export, fetches each
// file through its link without the API token, and checks its SHA-256.
func TestExportCreateDownload(t *testing.T) {
	t.Parallel()
	const body = "project,purl\nteam/a,pkg:npm/x\n"
	sum := sha256.Sum256([]byte(body))
	var (
		gets      atomic.Int32
		tokenSent atomic.Bool
		corrupt   atomic.Bool
	)
	export := func(state, files string) string {
		return fmt.Sprintf(`{"id":"exp_1","dataset":"usage","format":"csv","state":%q,"created_at":"2026-12-25T12:00:00Z","by":"admin","files":[%s]}`, state, files)
	}
	file := fmt.Sprintf(`{"name":"usage.csv","rows":1,"bytes":%d,"sha256":%q,"url":"/downloads/tok","expires_at":"2026-12-25T12:15:00Z"}`, len(body), hex.EncodeToString(sum[:]))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/downloads/tok":
			tokenSent.Store(r.Header.Get("Authorization") != "")
			if corrupt.Load() {
				_, _ = io.WriteString(w, "tampered")
				return
			}
			_, _ = io.WriteString(w, body)
		case r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, export("queued", ""))
		default:
			w.Header().Set("Content-Type", "application/json")
			if gets.Add(1) == 1 {
				_, _ = io.WriteString(w, export("running", ""))
				return
			}
			_, _ = io.WriteString(w, export("done", file))
		}
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	dir := t.TempDir()
	got := airlockctl(t, vars, "export", "create", "usage", "--download", dir)
	if got.code != 0 || !strings.Contains(got.stdout, "usage.csv: 1 rows") || !strings.Contains(got.stderr, "sha256 checked") {
		t.Fatalf("create --download: %+v", got)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "usage.csv")); err != nil || string(b) != body {
		t.Errorf("downloaded %q: %v", b, err)
	}
	if tokenSent.Load() {
		t.Error("the download sent the API token")
	}
	corrupt.Store(true)
	dir = t.TempDir()
	if got := airlockctl(t, vars, "export", "show", "exp_1", "--download", dir); got.code == 0 || !strings.Contains(got.stderr, "SHA-256") {
		t.Errorf("a corrupt download: %+v", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("a corrupt download left %v", entries)
	}
	if got := airlockctl(t, vars, "export", "show", "exp_1"); got.code != 0 || !strings.Contains(got.stdout, "/downloads/tok (until 2026-12-25T12:15:00Z)") {
		t.Errorf("show: %+v", got)
	}
	if got := airlockctl(t, vars, "export", "create", "events", "--since", "yesterday"); got.code != 2 {
		t.Errorf("bad --since: %+v", got)
	}
}
