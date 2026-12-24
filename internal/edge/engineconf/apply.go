package engineconf

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// Options configures an Applier. Every field but Base and Exec is
// required.
type Options struct {
	Binary  string // the engine's CLI, proxy
	Path    string // the file the engine starts with
	Socket  string // the engine's control socket
	Base    string // the operator's base file; empty for none
	Scanner Scanner
	// Exec runs the engine's CLI and returns its combined output; nil runs
	// it with os/exec.
	Exec    func(ctx context.Context, name string, args ...string) ([]byte, error)
	Log     *slog.Logger
	Metrics prometheus.Registerer
}

// Applier renders the engine's file and applies it.
type Applier struct {
	opts    Options
	base    map[string]any
	mu      sync.Mutex // one apply at a time
	refused []byte     // the last file the engine refused, not tried again
	applies *prometheus.CounterVec
	ok      prometheus.Gauge
	entries prometheus.Gauge
}

// Results of an apply, as the metric counts them.
const (
	resultApplied   = "applied"
	resultUnchanged = "unchanged"
	resultRefused   = "refused" // config test or reload refused the file
	resultError     = "error"   // the engine could not be reached, or a file not written
)

// New returns an Applier, reading the base file once.
func New(opts Options) (*Applier, error) {
	if opts.Binary == "" || opts.Path == "" || opts.Socket == "" || opts.Scanner.URL == "" || opts.Scanner.Token == "" ||
		opts.Scanner.SigningKey == "" || opts.Scanner.Timeout <= 0 || opts.Log == nil || opts.Metrics == nil {
		return nil, errors.New("engineconf: every option but Base and Exec is required")
	}
	if opts.Exec == nil {
		opts.Exec = run
	}
	base, err := Base(opts.Base)
	if err != nil {
		return nil, err
	}
	a := &Applier{
		opts: opts, base: base,
		applies: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "airlock_edge_engine_config_applies_total",
			Help: "Attempts to apply the engine's configuration, by result: applied, unchanged, refused (by the engine) or error.",
		}, []string{"result"}),
		ok: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "airlock_edge_engine_config_ok",
			Help: "1 when the engine runs the configuration rendered from the current snapshot; 0 when the last attempt failed. Alert when 0.",
		}),
		entries: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "airlock_edge_engine_denylist_entries",
			Help: "Denylist entries the engine reported after the last apply.",
		}),
	}
	for _, r := range []string{resultApplied, resultUnchanged, resultRefused, resultError} {
		a.applies.WithLabelValues(r)
	}
	for _, c := range []prometheus.Collector{a.applies, a.ok, a.entries} {
		if err := opts.Metrics.Register(c); err != nil {
			return nil, fmt.Errorf("register engine config metrics: %w", err)
		}
	}
	return a, nil
}

func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // G204: the configured engine CLI, fixed arguments.
	if err != nil {
		return out, fmt.Errorf("%s %s: %w", filepath.Base(name), args[0], err)
	}
	return out, nil
}

// Write renders the file from snap (nil for none), has the engine check
// it, and writes it, without reloading: the file the engine starts with.
func (a *Applier) Write(ctx context.Context, snap *snapshot.Snapshot) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, err := a.render(snap)
	if err != nil {
		return err
	}
	if err := a.test(ctx, r.YAML); err != nil {
		return err
	}
	return keep(a.opts.Path, r.YAML)
}

// Apply renders the file from snap and, if it changed, has the engine
// check it, writes it and reloads the engine, then checks the engine's
// denylist entry count. If the engine refuses the file, the previous one
// is put back, so a restart starts with the settings in effect, and the
// refused one is kept beside it for diagnosis.
func (a *Applier) Apply(ctx context.Context, snap *snapshot.Snapshot) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	result, err := a.apply(ctx, snap)
	a.applies.WithLabelValues(result).Inc()
	switch result {
	case resultApplied, resultUnchanged:
		a.ok.Set(1)
	default:
		a.ok.Set(0)
	}
	return err
}

func (a *Applier) apply(ctx context.Context, snap *snapshot.Snapshot) (string, error) {
	r, err := a.render(snap)
	if err != nil {
		return resultError, err
	}
	live, err := os.ReadFile(a.opts.Path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return resultError, fmt.Errorf("read engine config: %w", err)
	}
	if bytes.Equal(live, r.YAML) {
		return resultUnchanged, nil
	}
	if bytes.Equal(a.refused, r.YAML) {
		return resultRefused, errors.New("the engine refused this configuration before; waiting for a snapshot that renders differently")
	}
	if err := a.test(ctx, r.YAML); err != nil {
		a.refuse(r.YAML)
		return resultRefused, err
	}
	if err := keep(a.opts.Path, r.YAML); err != nil {
		return resultError, err
	}
	if out, err := a.opts.Exec(ctx, a.opts.Binary, "reload", "--control-socket", a.opts.Socket); err != nil {
		if rerr := keep(a.opts.Path, live); rerr != nil {
			return resultError, errors.Join(err, rerr)
		}
		if bytes.Contains(out, []byte("configuration rejected")) { // proxy reload: "configuration rejected, current settings unchanged: …"
			a.refuse(r.YAML)
			return resultRefused, fmt.Errorf("the engine refused the configuration: %w: %s", err, firstLine(out))
		}
		return resultError, fmt.Errorf("reload the engine: %w: %s", err, firstLine(out))
	}
	a.refused = nil
	return resultApplied, a.check(ctx, r)
}

func (a *Applier) render(snap *snapshot.Snapshot) (Rendered, error) {
	r, err := Render(a.base, snap, a.opts.Scanner)
	if err != nil {
		return Rendered{}, err
	}
	if len(r.Skipped) > 0 {
		a.opts.Log.Error("denied versions left out of the engine's denylist: the engine would refuse them", "purls", r.Skipped)
	}
	return r, nil
}

// test has the engine check body, offline.
func (a *Applier) test(ctx context.Context, body []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(a.opts.Path), ".engine-test-*.yaml")
	if err != nil {
		return fmt.Errorf("check engine config: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // A scratch file.
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("check engine config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("check engine config: %w", err)
	}
	if out, err := a.opts.Exec(ctx, a.opts.Binary, "config", "test", "-c", tmp.Name()); err != nil {
		return fmt.Errorf("the engine refused the configuration: %w: %s", err, firstLine(out))
	}
	return nil
}

// refuse remembers a refused file and keeps it beside the live one.
func (a *Applier) refuse(body []byte) {
	a.refused = body
	if err := keep(a.opts.Path+".rejected", body); err != nil {
		a.opts.Log.Warn("could not keep the refused engine config", obs.KeyErr, err)
	}
}

var denylistEntries = regexp.MustCompile(`(?m)^Denylist entries: (\d+)$`)

// check compares the engine's denylist entry count with the file's.
func (a *Applier) check(ctx context.Context, r Rendered) error {
	out, err := a.opts.Exec(ctx, a.opts.Binary, "status", "--control-socket", a.opts.Socket)
	if err != nil {
		return fmt.Errorf("engine status after reload: %w: %s", err, firstLine(out))
	}
	m := denylistEntries.FindSubmatch(out)
	if m == nil {
		return fmt.Errorf("engine status after reload: no denylist entry count in %q", firstLine(out))
	}
	n, _ := strconv.Atoi(string(m[1])) // The pattern matched digits only.
	a.entries.Set(float64(n))
	if n != r.Denied {
		return fmt.Errorf("the engine reports %d denylist entries after reload, want %d", n, r.Denied)
	}
	return nil
}

func firstLine(b []byte) string {
	line, _, _ := bytes.Cut(bytes.TrimSpace(b), []byte("\n"))
	return string(line)
}

// Run applies each snapshot sent on changes, the latest first, and tries
// again every retry while the last attempt failed, until ctx is done.
func (a *Applier) Run(ctx context.Context, latest func() *snapshot.Snapshot, changed <-chan struct{}, retry time.Duration) {
	tick := time.NewTicker(retry)
	defer tick.Stop()
	failed := true // Apply once at start: the engine may have started from an older file.
	for {
		if failed {
			err := a.Apply(ctx, latest())
			failed = err != nil
			if failed && ctx.Err() == nil {
				a.opts.Log.WarnContext(ctx, "engine config not applied; the engine keeps its current settings", obs.KeyErr, err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
			failed = true
		case <-tick.C:
		}
	}
}

// keep writes body to path atomically, readable by its owner only.
func keep(path string, body []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".engine-*.yaml")
	if err != nil {
		return fmt.Errorf("write engine config: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // Gone after the rename.
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write engine config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write engine config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write engine config: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("write engine config: %w", err)
	}
	return nil
}

// Secrets are the values the edge shares with the engine: the bearer
// token the engine sends to admission, and the engine's scan signing key.
// They are made once and kept, readable by the edge's account only, in
// the directory it shares with the engine.
type Secrets struct {
	AdmissionToken string `json:"admission_token"`
	SigningKey     string `json:"scan_signing_key"`
}

// LoadSecrets reads the secrets kept at path, making them first if there
// are none.
func LoadSecrets(path string) (Secrets, error) {
	var s Secrets
	b, err := os.ReadFile(path) //nolint:gosec // G304: the configured directory.
	if err == nil {
		if err := json.Unmarshal(b, &s); err != nil || s.AdmissionToken == "" || s.SigningKey == "" {
			return Secrets{}, fmt.Errorf("engine secrets %s are unreadable; delete the file to make new ones", path)
		}
		return s, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Secrets{}, fmt.Errorf("read engine secrets: %w", err)
	}
	s = Secrets{AdmissionToken: random(), SigningKey: random()}
	b, err = json.Marshal(s)
	if err != nil {
		return Secrets{}, fmt.Errorf("make engine secrets: %w", err)
	}
	if err := keep(path, b); err != nil {
		return Secrets{}, err
	}
	return s, nil
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+).
	return hex.EncodeToString(b)
}
