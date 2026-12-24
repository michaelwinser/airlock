package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSettingsCommands(t *testing.T) {
	t.Parallel()
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, r.Method+" "+string(b))
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			_, _ = io.WriteString(w, `{"identity":{"require_registered_project":true},"updated_at":"2026-12-23T12:00:00Z"}`)
			return
		}
		_, _ = io.WriteString(w, `{"identity":{"require_registered_project":false}}`)
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}

	if got := airlockctl(t, vars, "settings", "show"); got.code != 0 || got.stdout != "require-registered-project  off\n(never changed)\n" {
		t.Errorf("show: exit %d %q %q", got.code, got.stdout, got.stderr)
	}
	got := airlockctl(t, vars, "settings", "set", "require-registered-project", "on")
	want := "require-registered-project  on\n(last changed 2026-12-23T12:00:00Z)\nEdges apply changes within 60 s.\n"
	if got.code != 0 || got.stdout != want {
		t.Errorf("set: exit %d %q %q", got.code, got.stdout, got.stderr)
	}
	if bodies[1] != `PATCH {"identity":{"require_registered_project":true}}` {
		t.Errorf("set sent %q", bodies[1])
	}
	for _, args := range [][]string{{"settings", "set", "require-registered-projects", "on"}, {"settings", "set", "require-registered-project", "yes"}} {
		if got := airlockctl(t, vars, args...); got.code != 2 || !strings.Contains(got.stderr, "require-registered-project") {
			t.Errorf("%v: exit %d %q, want 2 naming the setting", args, got.code, got.stderr)
		}
	}
	if len(bodies) != 2 {
		t.Errorf("%d requests, want none for bad usage", len(bodies))
	}
}
