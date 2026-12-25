package engineconf

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

var scanner = Scanner{URL: "http://edge:9091/_airlock/admission", Token: "tok", SigningKey: "key", Timeout: 30 * time.Second}

func snap(denied ...snapshot.Denied) *snapshot.Snapshot {
	return &snapshot.Snapshot{
		Schema: snapshot.SchemaV2, Revision: 3,
		Decisions: &snapshot.Decisions{Denied: denied},
		Cooldown:  &snapshot.Cooldown{Ecosystems: map[string]rules.Duration{"npm": rules.Duration(72 * time.Hour), "oci": rules.Duration(time.Hour)}},
	}
}

func TestRender(t *testing.T) {
	t.Parallel()
	r, err := Render(map[string]any{"storage": map[string]any{"url": "file:///data"}}, snap(
		snapshot.Denied{PURL: "pkg:npm/%40scope/evil@1.0.0", ID: "d_1", Reason: "denied by policy:\nrule a (MAL-1)"},
		snapshot.Denied{PURL: "pkg:golang/x.test/m@1.0.0", ID: "d_2", Reason: "no v"},
		snapshot.Denied{PURL: "pkg:golang/x.test/m@v1.0.0", ID: "d_3", Reason: "ok"},
	), scanner)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Storage  map[string]string `yaml:"storage"`
		Denylist struct {
			Packages []entry `yaml:"packages"`
		} `yaml:"denylist"`
		Cooldown struct {
			Ecosystems map[string]string `yaml:"ecosystems"`
		} `yaml:"cooldown"`
		Scanning struct {
			Enabled  bool `yaml:"enabled"`
			FailOpen bool `yaml:"fail_open"`
			Scanners []struct {
				URL     string            `yaml:"url"`
				Mode    string            `yaml:"mode"`
				Headers map[string]string `yaml:"headers"`
			} `yaml:"scanners"`
		} `yaml:"scanning"`
	}
	if err := yaml.Unmarshal(r.YAML, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Storage["url"] != "file:///data" {
		t.Error("base not kept")
	}
	want := []entry{{PURL: "pkg:npm/%40scope/evil@1.0.0", Reason: "denied by policy: rule a (MAL-1)"}, {PURL: "pkg:golang/x.test/m@v1.0.0", Reason: "ok"}}
	if r.Denied != 2 || len(doc.Denylist.Packages) != 2 || doc.Denylist.Packages[0] != want[0] || doc.Denylist.Packages[1] != want[1] {
		t.Errorf("denylist %+v (%d)", doc.Denylist.Packages, r.Denied)
	}
	if len(r.Skipped) != 1 || r.Skipped[0] != "pkg:golang/x.test/m@1.0.0" {
		t.Errorf("skipped %v", r.Skipped)
	}
	if len(doc.Cooldown.Ecosystems) != 1 || doc.Cooldown.Ecosystems["npm"] != "72h0m0s" {
		t.Errorf("cooldown %v", doc.Cooldown.Ecosystems)
	}
	sc := doc.Scanning
	if !sc.Enabled || sc.FailOpen || len(sc.Scanners) != 1 || sc.Scanners[0].Mode != "block" || sc.Scanners[0].Headers["Authorization"] != "Bearer tok" {
		t.Errorf("scanning %+v", sc)
	}
	// Approved versions leave cooldown, as do what waivers of age rules
	// cover; other waivers do not.
	ex := snap()
	ex.Policy = &snapshot.Policy{Rules: []rules.Rule{{ID: "p/cooldown", Effect: rules.EffectRequire, Age: rules.Duration(time.Hour)}, {ID: "p/x", Effect: rules.EffectDeny}}}
	ex.Exemptions = []snapshot.Exemption{
		{PURL: "pkg:npm/%40acme/vendored", Waived: []string{"p/cooldown"}},
		{PURL: "pkg:npm/fresh@2.0.0", Approved: true, Reason: "approved by alice:\nurgent fix"},
		{PURL: "pkg:npm/other@1.0.0", Waived: []string{"p/x"}},
		{PURL: "pkg:npm/waived@3.0.0", Waived: []string{"p/cooldown"}, Reason: "waiver w_1"},
	}
	r, err = Render(nil, ex, scanner)
	if err != nil {
		t.Fatal(err)
	}
	var cool struct {
		Cooldown struct {
			Exempt   []entry           `yaml:"exempt"`
			Packages map[string]string `yaml:"packages"`
		} `yaml:"cooldown"`
	}
	if err := yaml.Unmarshal(r.YAML, &cool); err != nil {
		t.Fatal(err)
	}
	if e := cool.Cooldown.Exempt; len(e) != 2 || e[0] != (entry{PURL: "pkg:npm/fresh@2.0.0", Reason: "approved by alice: urgent fix"}) ||
		e[1] != (entry{PURL: "pkg:npm/waived@3.0.0", Reason: "waiver w_1"}) {
		t.Errorf("cooldown.exempt %+v", e)
	}
	if p := cool.Cooldown.Packages; len(p) != 1 || p["pkg:npm/%40acme/vendored"] != "0" {
		t.Errorf("cooldown.packages %+v", p)
	}
	// No snapshot: an empty denylist and cooldown, and the scanner.
	if r, err := Render(nil, nil, scanner); err != nil || r.Denied != 0 || !bytes.Contains(r.YAML, []byte("packages: []")) {
		t.Errorf("no snapshot: %v\n%s", err, r.YAML)
	}
}

// TestFetchBase: with scanners, they reach the engine at fetch_base_url;
// without one, the engine's default stands.
func TestFetchBase(t *testing.T) {
	t.Parallel()
	withFetch := scanner
	withFetch.FetchBaseURL = "http://engine:8080"
	if r, err := Render(nil, nil, withFetch); err != nil || !bytes.Contains(r.YAML, []byte("fetch_base_url: http://engine:8080")) {
		t.Errorf("fetch_base_url: %v\n%s", err, r.YAML)
	}
	if r, err := Render(nil, nil, scanner); err != nil || bytes.Contains(r.YAML, []byte("fetch_base_url")) {
		t.Errorf("fetch_base_url rendered without one: %v\n%s", err, r.YAML)
	}
}

func TestBaseRefusesRenderedKeys(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "base.yaml")
	if err := os.WriteFile(path, []byte("denylist:\n  packages: []\nscanning: {}\nlisten: :8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Base(path); err == nil || !strings.Contains(err.Error(), "denylist, scanning") {
		t.Errorf("Base = %v", err)
	}
}

func TestAcceptable(t *testing.T) {
	t.Parallel()
	for purl, ok := range map[string]bool{
		"pkg:npm/left-pad@1.3.0": true, "pkg:npm/%40s/x@1.0.0": true, "pkg:golang/x.test/m@v1.0.0": true,
		"pkg:gem/rails@7.0.0": true, "pkg:pypi/requests@2.31.0": true, "pkg:cargo/serde@1.0.0": true,
		"pkg:golang/x.test/m@1.0.0": false, "pkg:npm/left-pad": false, "pkg:npm/left-pad@": false,
		"pkg:rubygems/rails@7.0.0": false, "pkg:npm/x@1.0.0?arch=x": false, "npm/x@1": false,
	} {
		if err := Acceptable(purl); (err == nil) != ok {
			t.Errorf("Acceptable(%s) = %v", purl, err)
		}
	}
}

// engine fakes the engine's CLI.
type engine struct {
	calls   []string
	test    error  // config test fails
	reload  []byte // output of a failed reload
	entries string // status's denylist count
}

func (e *engine) exec(_ context.Context, _ string, args ...string) ([]byte, error) {
	e.calls = append(e.calls, args[0])
	switch args[0] {
	case "config":
		return []byte("invalid configuration: x"), e.test
	case "reload":
		if e.reload != nil {
			return e.reload, errors.New("exit status 1")
		}
		return []byte("Reloaded denylist and cooldown exemptions."), nil
	default:
		return []byte("Running (PID 1)\nDenylist entries: " + e.entries + "\nCooldown exemptions: 0\n"), nil
	}
}

func newApplier(t *testing.T, e *engine) (*Applier, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "engine.yaml")
	a, err := New(Options{
		Binary: "proxy", Path: path, Socket: "/run/control.sock", Scanner: scanner, Exec: e.exec,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return a, path
}

func TestApply(t *testing.T) {
	t.Parallel()
	e := &engine{entries: "0"}
	a, path := newApplier(t, e)
	ctx := t.Context()
	if err := a.Write(ctx, nil); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(path)
	if err := a.Apply(ctx, nil); err != nil || strings.Join(e.calls, ",") != "config" {
		t.Errorf("unchanged: %v, calls %v", err, e.calls)
	}

	one := snap(snapshot.Denied{PURL: "pkg:npm/evil@1.0.0", ID: "d_1", Reason: "r"})
	e.calls, e.entries = nil, "1"
	if err := a.Apply(ctx, one); err != nil || strings.Join(e.calls, ",") != "config,reload,status" {
		t.Fatalf("apply: %v, calls %v", err, e.calls)
	}
	applied, _ := os.ReadFile(path)
	if bytes.Equal(first, applied) || !bytes.Contains(applied, []byte("pkg:npm/evil@1.0.0")) {
		t.Error("the file was not written")
	}

	applyRefusals(t, a, e, path, applied)
}

// applyRefusals: refusals, an unreachable engine and a wrong count.
func applyRefusals(t *testing.T, a *Applier, e *engine, path string, applied []byte) {
	t.Helper()
	ctx := t.Context()
	one := snap(snapshot.Denied{PURL: "pkg:npm/evil@1.0.0", ID: "d_1", Reason: "r"})
	// The engine refuses a reload: the previous file is put back and the
	// refused one kept, and it is not tried again.
	two := snap(snapshot.Denied{PURL: "pkg:npm/evil@1.0.0", ID: "d_1", Reason: "r"}, snapshot.Denied{PURL: "pkg:npm/evil@2.0.0", ID: "d_2", Reason: "r"})
	e.reload = []byte("configuration rejected, current settings unchanged: invalid configuration: x")
	if err := a.Apply(ctx, two); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("refused reload: %v", err)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, applied) {
		t.Error("the refused file was left in place")
	}
	if rej, err := os.ReadFile(path + ".rejected"); err != nil || !bytes.Contains(rej, []byte("evil@2.0.0")) {
		t.Errorf("refused file not kept: %v", err)
	}
	e.calls = nil
	if err := a.Apply(ctx, two); err == nil || len(e.calls) != 0 {
		t.Errorf("tried a refused file again: %v %v", err, e.calls)
	}

	// The engine is unreachable: an error, the file put back, retried.
	e.reload = []byte("dial unix /run/control.sock: connect: no such file or directory")
	three := snap()
	if err := a.Apply(ctx, three); err == nil || strings.Contains(err.Error(), "refused") {
		t.Errorf("unreachable: %v", err)
	}
	e.reload, e.calls, e.entries = nil, nil, "0"
	if err := a.Apply(ctx, three); err != nil || len(e.calls) != 3 {
		t.Errorf("retry: %v %v", err, e.calls)
	}
	// A count that disagrees is reported.
	e.entries = "5"
	if err := a.Apply(ctx, one); err == nil || !strings.Contains(err.Error(), "reports 5") {
		t.Errorf("count: %v", err)
	}
	// config test refuses: nothing written.
	e.test, e.calls = errors.New("exit status 1"), nil
	if err := a.Apply(ctx, two); err == nil || strings.Join(e.calls, ",") != "config" {
		t.Errorf("config test: %v %v", err, e.calls)
	}
}

func TestLoadSecrets(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "secrets.json")
	s, err := LoadSecrets(path)
	if err != nil || len(s.AdmissionToken) != 64 || s.AdmissionToken == s.SigningKey {
		t.Fatalf("made %+v, %v", s, err)
	}
	if again, err := LoadSecrets(path); err != nil || again != s {
		t.Errorf("not kept: %+v %v", again, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}
