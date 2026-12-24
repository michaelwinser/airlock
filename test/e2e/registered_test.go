//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// settingDeadline is M2's exit criterion: edges follow a setting change
// within 60 s.
const settingDeadline = 60 * time.Second

// TestTypoIsRefusedWhenRegistrationIsRequired is M2's third exit
// criterion: with require-registered-project on, a mistyped project name
// is refused within 60 s of the change, with the reason and the next step,
// while the registered project still installs. A restarted edge, with the
// control plane down, keeps refusing it from its kept snapshot. The test
// turns the setting off again, and waits for the edge to see that, so the
// tests after it are unaffected.
func TestTypoIsRefusedWhenRegistrationIsRequired(t *testing.T) {
	path := cachedTarball(t)
	project := fmt.Sprintf("e2e/registered-%d", time.Now().UnixNano())
	typo := project + "x"
	admin := cpClient(t)
	if r, err := admin.CreateProjectWithResponse(t.Context(), gen.CreateProjectJSONRequestBody{Path: project}); err != nil || r.JSON201 == nil {
		t.Fatalf("register %s: %v", project, err)
	}
	t.Cleanup(func() { // Whatever happens, leave the stack as it was.
		_, _, _ = dockerCtx(context.Background(), 2*time.Minute, compose("start", "cp")...)
		setRequired(context.Background(), t, false)
		waitFor(t, "the edge to accept unregistered projects again", func() bool { return fetch(t, path, typo) == http.StatusOK })
	})

	if code := fetch(t, path, typo); code != http.StatusOK {
		t.Fatalf("before the change: %s got %d, want 200", typo, code)
	}
	changed := time.Now()
	setRequired(t.Context(), t, true)
	waitFor(t, "the edge to refuse "+typo, func() bool { return fetch(t, path, typo) == http.StatusForbidden })
	t.Logf("refused %s %.1fs after the setting changed", typo, time.Since(changed).Seconds())
	if took := time.Since(changed); took > settingDeadline {
		t.Errorf("took %s, more than %s", took, settingDeadline)
	}
	body := fetchBody(t, path, typo)
	for _, want := range []string{"is not registered", "airlockctl project create " + typo} {
		if !strings.Contains(body, want) {
			t.Errorf("refusal %q lacks %q", body, want)
		}
	}
	if code := fetch(t, path, project+"~b1"); code != http.StatusOK {
		t.Errorf("registered project %s: %d, want 200", project, code)
	}

	// NFR-2: the edge restarts with the control plane down and decides
	// from the snapshot it kept.
	if _, stderr, err := docker(t, 2*time.Minute, compose("stop", "cp")...); err != nil {
		t.Fatalf("stop cp: %v: %s", err, stderr)
	}
	if _, stderr, err := docker(t, 2*time.Minute, compose("restart", "edge")...); err != nil {
		t.Fatalf("restart edge: %v: %s", err, stderr)
	}
	waitFor(t, "the restarted edge to answer", func() bool { return fetch(t, path, project) != 0 })
	if code := fetch(t, path, typo); code != http.StatusForbidden {
		t.Errorf("restarted edge, control plane down: %s got %d, want 403 from the kept snapshot", typo, code)
	}
	if code := fetch(t, path, project); code != http.StatusOK {
		t.Errorf("restarted edge, control plane down: %s got %d, want 200", project, code)
	}
	startCP(t)
}

func setRequired(ctx context.Context, t *testing.T, on bool) {
	t.Helper()
	body := gen.UpdateSettingsJSONRequestBody{}
	apply := map[bool]string{true: "on", false: "off"}[on]
	body.Identity = &struct {
		RequireRegisteredProject *bool `json:"require_registered_project,omitempty"`
	}{RequireRegisteredProject: &on}
	r, err := cpClient(t).UpdateSettingsWithResponse(ctx, body)
	if err != nil || r.JSON200 == nil || r.JSON200.Identity.RequireRegisteredProject != on {
		t.Errorf("turn require-registered-project %s: %v", apply, err)
	}
}

// fetch returns the status of a GET through the edge as identity, or 0 if
// the edge did not answer.
func fetch(t *testing.T, path, identity string) int {
	t.Helper()
	code, _ := fetchWith(t, path, identity)
	return code
}

func fetchBody(t *testing.T, path, identity string) string {
	t.Helper()
	_, body := fetchWith(t, path, identity)
	return body
}

func fetchWith(t *testing.T, path, identity string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, edgeURL()+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+identity)
	resp, err := edgeClient(t).Do(req)
	if err != nil {
		return 0, ""
	}
	defer func() { _ = resp.Body.Close() }() // Read-only.
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// waitFor polls cond every half second, failing the test after
// settingDeadline.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(settingDeadline)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waited %s for %s", settingDeadline, what)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
