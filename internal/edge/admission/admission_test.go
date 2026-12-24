package admission

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/edge/snapsync"
	"github.com/michaelwinser/airlock/internal/shared/affected"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

type fake struct {
	st    snapsync.State
	ok    bool
	fresh bool
}

func (f *fake) State() (snapsync.State, bool) { return f.st, f.ok }
func (f *fake) Fresh(time.Duration) bool      { return f.fresh }

func state(t *testing.T, failMode string) snapsync.State {
	t.Helper()
	rs := []rules.Rule{
		{ID: "p/mal", When: `advisories.exists(a, a.id.startsWith("MAL-"))`, Effect: rules.EffectDeny, Mode: rules.ModeEnforce, Stages: []string{rules.StageAdmission}},
		{ID: "p/crit", When: `advisories.exists(a, a.severity == "critical")`, Effect: rules.EffectDeny, Mode: rules.ModeMonitor, Stages: []string{rules.StageAdmission}},
		// An approval rule, as snapshots carry it (effect deny).
		{ID: "p/approve", When: `pkg.name == "fresh"`, Effect: rules.EffectDeny, Mode: rules.ModeEnforce, Stages: []string{rules.StageAdmission}, Approval: &rules.Approval{}},
	}
	compiled, errs := rules.CompileAll(rs)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return snapsync.State{
		Snapshot: snapshot.Snapshot{
			Schema: snapshot.SchemaV2, Revision: 2,
			Policy:    &snapshot.Policy{FailMode: failMode, Rules: rs},
			Decisions: &snapshot.Decisions{Denied: []snapshot.Denied{{PURL: "pkg:npm/%40scope/bad@1.0.0", ID: "d_1", Reason: "denied by policy: rule p/x"}}},
		},
		Rules: compiled,
		Index: &snapshot.AdvisoryIndex{Schema: snapshot.AdvisorySchema, Packages: map[string][]snapshot.IndexedAdvisory{
			"pkg:npm/evil":      {{ID: "MAL-2026-1", Severity: "critical", Package: affected.Package{Versions: []string{"1.0.0"}}}},
			"pkg:pypi/crit-pkg": {{ID: "GHSA-1", Severity: "critical", Package: affected.Package{Versions: []string{"2.0"}}}},
		}},
	}
}

func newHandler(t *testing.T, f *fake, notices ...*[]Notice) http.Handler {
	t.Helper()
	var notify func(Notice)
	if len(notices) > 0 {
		notify = func(n Notice) { *notices[0] = append(*notices[0], n) }
	}
	h, err := New(Options{
		State: f, Token: "tok", StaleAfter: time.Minute, Clock: clocktest.New(time.Unix(0, 0)),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: prometheus.NewRegistry(), Notify: notify,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func ask(t *testing.T, h http.Handler, token, purl string) (int, Verdict) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"purl": purl, "ecosystem": "x", "name": "x", "version": "x", "fetch_url": "http://engine/_internal/scan-fetch"})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, Path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var v Verdict
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, v
}

func TestAdmission(t *testing.T) {
	t.Parallel()
	f := &fake{st: state(t, "closed"), ok: true, fresh: true}
	var notices []Notice
	h := newHandler(t, f, &notices)
	for _, c := range []struct {
		name, purl string
		allowed    bool
		reason     string
	}{
		{"denied decision", "pkg:npm/%40scope/bad@1.0.0", false, "rule p/x"},
		{"MAL- at admission", "pkg:npm/evil@1.0.0", false, "p/mal (MAL-2026-1); details: airlockctl why pkg:npm/evil@1.0.0"},
		{"another version", "pkg:npm/evil@1.0.1", true, ""},
		{"monitor never refuses", "pkg:pypi/Crit_Pkg@2.0", true, ""},
		{"no advisories", "pkg:cargo/serde@1.0.0", true, ""},
		{"unreadable", "npm/evil", false, "cannot read"},
		{"approval rule", "pkg:npm/fresh@2.0.0", false, "pending approval: rule p/approve; approval has been requested: an approver runs airlockctl approve pkg:npm/fresh@2.0.0"},
	} {
		code, v := ask(t, h, "tok", c.purl)
		if code != http.StatusOK || v.Allowed != c.allowed || !strings.Contains(v.Reason, c.reason) {
			t.Errorf("%s: %d %+v", c.name, code, v)
		}
	}
	if code, _ := ask(t, h, "wrong", "pkg:npm/evil@1.0.0"); code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", code)
	}
	// Notices for every verdict but the decided and the unreadable ones.
	if len(notices) != 5 || notices[4].Allowed || notices[0] != (Notice{Ecosystem: "npm", Package: "pkg:npm/evil", Version: "1.0.0"}) || !notices[1].Allowed ||
		notices[2].Package != "pkg:pypi/crit-pkg" {
		t.Errorf("notices %+v", notices)
	}
}

func TestAdmissionStale(t *testing.T) {
	t.Parallel()
	closed := &fake{st: state(t, "closed"), ok: true}
	if _, v := ask(t, newHandler(t, closed), "tok", "pkg:cargo/serde@1.0.0"); v.Allowed || !strings.Contains(v.Reason, "control plane has not answered") {
		t.Errorf("closed and stale: %+v", v)
	}
	open := &fake{st: state(t, "open"), ok: true}
	h := newHandler(t, open)
	if _, v := ask(t, h, "tok", "pkg:cargo/serde@1.0.0"); !v.Allowed {
		t.Errorf("open and stale: %+v", v)
	}
	if _, v := ask(t, h, "tok", "pkg:npm/evil@1.0.0"); v.Allowed {
		t.Errorf("open and stale still applies the rules it has: %+v", v)
	}
	// No snapshot, or no policy: nothing is refused, stale or not.
	for _, f := range []*fake{{}, {st: snapsync.State{Snapshot: snapshot.Snapshot{Schema: snapshot.SchemaV2}}, ok: true}} {
		if _, v := ask(t, newHandler(t, f), "tok", "pkg:npm/evil@1.0.0"); !v.Allowed {
			t.Errorf("no policy: %+v", v)
		}
	}
}
