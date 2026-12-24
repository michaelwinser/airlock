//go:build dtrack

package dtrack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// TestRealDependencyTrack runs the connector's client against a real
// Dependency-Track (the nightly workflow, ADR-0018), set by DTRACK_URL,
// DTRACK_API_KEY (the Automation team's, with the permissions in
// docs/configuration.md and VULNERABILITY_ANALYSIS) and
// DTRACK_ADMIN_PASSWORD (to make a test vulnerability). It checks what the
// fake in test/fixtureregistry assumes: an upload creates the project
// version with its components, and a finding's analysis comes back.
func TestRealDependencyTrack(t *testing.T) {
	base, key, pw := os.Getenv("DTRACK_URL"), os.Getenv("DTRACK_API_KEY"), os.Getenv("DTRACK_ADMIN_PASSWORD")
	if base == "" || key == "" || pw == "" {
		t.Skip("set DTRACK_URL, DTRACK_API_KEY and DTRACK_ADMIN_PASSWORD")
	}
	ctx := t.Context()
	c := &client{base: strings.TrimRight(base, "/"), key: key, hc: &http.Client{Timeout: time.Minute}}
	ns := time.Now().UnixNano()
	name, purl := fmt.Sprintf("airlock-nightly/p-%d", ns), "pkg:npm/lodash@4.17.20"
	bom := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","bom-ref":"a","name":"lodash","version":"4.17.20","purl":"` + purl + `"}]}`
	if err := c.upload(ctx, name, "main", []byte(bom)); err != nil {
		t.Fatal(err)
	}
	p, comps := uploaded(t, c, name)
	if comps[0].PURL != purl {
		t.Fatalf("components %+v", comps)
	}

	jwt := login(t, c.base, pw)
	vulnID := fmt.Sprintf("INT-AIRLOCK-%d", ns)
	var v struct{ UUID string }
	call(t, http.MethodPut, c.base+"/api/v1/vulnerability", "Bearer "+jwt, map[string]any{"vulnId": vulnID, "source": "INTERNAL", "severity": "HIGH", "title": "Airlock nightly"}, &v)
	call(t, http.MethodPost, c.base+"/api/v1/vulnerability/"+v.UUID+"/component/"+comps[0].UUID, "Bearer "+jwt, nil, nil)
	call(t, http.MethodPut, c.base+"/api/v1/analysis", "key "+key, map[string]any{
		"project": p.UUID, "component": comps[0].UUID, "vulnerability": v.UUID,
		"analysisState": "NOT_AFFECTED", "analysisJustification": "CODE_NOT_REACHABLE", "analysisDetails": "nightly", "isSuppressed": false,
	}, nil)

	fs, err := c.findings(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := vdr([]pulled{{Project: p, Components: comps, Findings: fs}})
	if err != nil {
		t.Fatal(err)
	}
	var got cdxBOM
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Vulns) != 1 || got.Vulns[0].ID != vulnID || got.Vulns[0].Analysis == nil || got.Vulns[0].Analysis.State != "not_affected" ||
		got.Vulns[0].Analysis.Detail != "nightly" || got.Vulns[0].Ratings[0].Severity != "high" || got.Vulns[0].Affects[0].Ref != purl {
		t.Errorf("report %s", raw)
	}
}

// uploaded waits for an upload to project version name/main to show its
// components: Dependency-Track processes uploads in the background.
func uploaded(t *testing.T, c *client, name string) (project, []component) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		ps, err := c.projects(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if p.Name != name || p.Version != "main" {
				continue
			}
			comps, err := c.components(t.Context(), p)
			if err != nil {
				t.Fatal(err)
			}
			if len(comps) > 0 {
				return p, comps
			}
		}
	}
	t.Fatalf("the upload of %s did not appear", name)
	return project{}, nil
}

func login(t *testing.T, base, pw string) string {
	t.Helper()
	resp, err := http.PostForm(base+"/api/v1/user/login", url.Values{"username": {"admin"}, "password": {pw}}) //nolint:noctx // A test.
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %v %v", err, resp)
	}
	defer func() { _ = resp.Body.Close() }()
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return b.String()
}

func call(t *testing.T, method, u, auth string, body, out any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequestWithContext(t.Context(), method, u, rd)
	req.Header.Set("Content-Type", "application/json")
	if k, ok := strings.CutPrefix(auth, "key "); ok {
		req.Header.Set("X-Api-Key", k)
	} else {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		t.Fatalf("%s %s: %d %s", method, u, resp.StatusCode, b.String())
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}
