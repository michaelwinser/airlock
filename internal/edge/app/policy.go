package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	gen "github.com/michaelwinser/airlock/api"

	"github.com/michaelwinser/airlock/internal/edge/admission"
	"github.com/michaelwinser/airlock/internal/edge/edgeconfig"
	"github.com/michaelwinser/airlock/internal/edge/engineconf"
	"github.com/michaelwinser/airlock/internal/edge/shipper"
	"github.com/michaelwinser/airlock/internal/edge/snapsync"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// engineRetry is how often a failed engine config apply is tried again.
const engineRetry = 5 * time.Second

// secretsPath keeps the secrets the edge shares with the engine beside
// the engine's file.
func secretsPath(cfg edgeconfig.Config) string {
	return filepath.Join(filepath.Dir(cfg.Engine.ConfigPath), "airlock-secrets.json")
}

// newApplier builds the engine config applier.
func newApplier(cfg edgeconfig.Config, log *slog.Logger, reg prometheus.Registerer) (*engineconf.Applier, engineconf.Secrets, error) {
	sec, err := engineconf.LoadSecrets(secretsPath(cfg))
	if err != nil {
		return nil, engineconf.Secrets{}, err //nolint:wrapcheck // Says what failed.
	}
	a, err := engineconf.New(engineconf.Options{
		Binary: cfg.Engine.CLI, Path: cfg.Engine.ConfigPath, Socket: cfg.Engine.ControlSocket, Base: cfg.Engine.BaseConfig,
		Scanner: engineconf.Scanner{
			URL: cfg.Admission.URL, Token: sec.AdmissionToken, SigningKey: sec.SigningKey, Timeout: cfg.Admission.Timeout.D(),
			FetchBaseURL: fetchBase(cfg),
		},
		Log: log, Metrics: reg,
	})
	if err != nil {
		return nil, engineconf.Secrets{}, err //nolint:wrapcheck // Says what failed.
	}
	return a, sec, nil
}

// RenderEngineConfig writes the file the engine starts with, from the last
// good snapshot on disk, or from none: airlock-edge render-engine-config,
// run before the engine starts (ADR-0015).
func RenderEngineConfig(ctx context.Context, cfg edgeconfig.Config, log *slog.Logger) error {
	if cfg.ControlPlane.URL == "" {
		return errors.New("render-engine-config needs control_plane.url: without a control plane there is no policy to render")
	}
	a, _, err := newApplier(cfg, log, prometheus.NewRegistry())
	if err != nil {
		return err
	}
	snap := keptSnapshot(cfg, log)
	if err := a.Write(ctx, snap); err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	rev := int64(0)
	if snap != nil {
		rev = snap.Revision
	}
	log.InfoContext(ctx, "wrote the engine config", "path", cfg.Engine.ConfigPath, "snapshot_revision", rev)
	return nil
}

// keptSnapshot is the kept snapshot, if it verifies.
func keptSnapshot(cfg edgeconfig.Config, log *slog.Logger) *snapshot.Snapshot {
	pub, err := snapshot.LoadPublicKey(cfg.ControlPlane.SnapshotPublicKeyFile)
	if err != nil {
		log.Warn("rendering the engine config without a snapshot", obs.KeyErr, err)
		return nil
	}
	b, err := os.ReadFile(cfg.Snapshot.Path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Warn("rendering the engine config without a snapshot", obs.KeyErr, err)
		}
		return nil
	}
	snap, err := snapshot.Open(b, pub)
	if err != nil {
		log.Warn("rendering the engine config without a snapshot: the kept one does not verify", obs.KeyErr, err)
		return nil
	}
	return &snap
}

// enforcer applies the policy in the snapshot: the engine's file, and the
// admission handler.
type enforcer struct {
	applier   *engineconf.Applier
	admission http.Handler
	rescanner *admission.Rescanner // nil without scanners
	latest    atomic.Pointer[snapshot.Snapshot]
	changed   chan struct{}
}

func newEnforcer(cfg edgeconfig.Config, syncer *snapsync.Syncer, ship *shipper.Shipper, clk clock.Clock, log *slog.Logger, reg prometheus.Registerer) (*enforcer, error) {
	a, sec, err := newApplier(cfg, log, reg)
	if err != nil {
		return nil, err
	}
	h, err := admission.New(admission.Options{
		State: syncer, Token: sec.AdmissionToken, StaleAfter: cfg.Snapshot.StaleAfter.D(), Clock: clk, Log: log, Metrics: reg,
		Notify: notifier(ship, clk), Scanners: scanners(cfg.Admission), Verdicts: verdicts(ship, clk),
		HTTP: &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8, IdleConnTimeout: time.Minute}},
	})
	if err != nil {
		return nil, fmt.Errorf("build admission: %w", err)
	}
	e := &enforcer{applier: a, admission: h, changed: make(chan struct{}, 1), rescanner: newRescanner(cfg, ship, clk, log)}
	if e.rescanner != nil {
		mux := http.NewServeMux()
		mux.Handle(admission.Path, h)
		mux.Handle(admission.FetchPath, e.rescanner)
		e.admission = mux
	}
	syncer.OnChange(func(st snapsync.State) {
		snap := st.Snapshot
		e.latest.Store(&snap)
		if e.rescanner != nil {
			e.rescanner.Request(snap.Scans)
		}
		select {
		case e.changed <- struct{}{}:
		default: // A change is already pending; the latest is read when it is handled.
		}
	})
	return e, nil
}

func (e *enforcer) start(ctx context.Context) (stop func()) {
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.applier.Run(runCtx, e.latest.Load, e.changed, engineRetry)
	}()
	rescanned := make(chan struct{})
	go func() {
		defer close(rescanned)
		if e.rescanner != nil {
			e.rescanner.Run(runCtx)
		}
	}()
	return func() { cancel(); <-done; <-rescanned }
}

// maxRescanBytes is the largest artifact an edge has scanned again.
const maxRescanBytes = 2 << 30

// newRescanner is the rescanner of an edge with scanners (DESIGN §7.6),
// or nil. Scanners fetch from it at the admission listener, by the host
// the engine reaches admission at.
func newRescanner(cfg edgeconfig.Config, ship *shipper.Shipper, clk clock.Clock, log *slog.Logger) *admission.Rescanner {
	if len(cfg.Admission.Scanners) == 0 {
		return nil
	}
	engine, err := url.Parse(cfg.Engine.URL)
	if err != nil {
		return nil // Validate checked it.
	}
	base := *engine
	if a, err := url.Parse(cfg.Admission.URL); err == nil {
		base = url.URL{Scheme: a.Scheme, Host: a.Host}
	}
	return admission.NewRescanner(admission.RescanOptions{
		Scanners: scanners(cfg.Admission), Engine: engine, LinkBase: base.String(), Dir: os.TempDir(), MaxBytes: maxRescanBytes,
		HTTP:       &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute}},
		EngineHTTP: &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{Proxy: nil}},
		Verdicts:   verdicts(ship, clk), Clock: clk, Log: log,
	})
}

// maybeEnforce returns the enforcer when there is a control plane, and
// nil otherwise.
func maybeEnforce(cfg edgeconfig.Config, syncer *snapsync.Syncer, ship *shipper.Shipper, opts Options, reg prometheus.Registerer) (*enforcer, error) {
	if syncer == nil {
		return nil, nil
	}
	return newEnforcer(cfg, syncer, ship, opts.Clock, opts.Log, reg)
}

// notifier ships admission's notices as admission.notice events, so the
// control plane records the version and decides it.
func notifier(ship *shipper.Shipper, clk clock.Clock) func(admission.Notice) {
	if ship == nil {
		return nil
	}
	ids := id.NewULID(clk)
	return func(n admission.Notice) {
		status := http.StatusOK
		if !n.Allowed {
			status = http.StatusForbidden
		}
		var filename *string
		if n.Filename != "" {
			filename = &n.Filename
		}
		ship.Notice(gen.UsageEvent{
			Id: ids.New(), Type: shipper.TypeAdmissionNotice, At: clk.Now().UTC(), Ecosystem: n.Ecosystem, Kind: "artifact",
			Purl: &n.Package, Version: &n.Version, Filename: filename, Status: status, Cache: "miss", Bytes: n.Size,
		})
	}
}

// scanners are the configured scanners, as admission calls them.
func scanners(a edgeconfig.Admission) []admission.Scanner {
	out := make([]admission.Scanner, len(a.Scanners))
	for i, s := range a.Scanners {
		out[i] = admission.Scanner{Name: s.Name, URL: s.URL, Token: s.Token.Reveal(), Timeout: a.ScanTimeout(s), Ecosystems: s.Ecosystems}
	}
	return out
}

// verdicts ships scanners' verdicts as scan.verdict events: evidence for
// the control plane (DESIGN §7.6).
func verdicts(ship *shipper.Shipper, clk clock.Clock) func([]admission.ScanVerdict) {
	if ship == nil {
		return nil
	}
	ids := id.NewULID(clk)
	return func(vs []admission.ScanVerdict) {
		for _, v := range vs {
			status := http.StatusOK
			if v.Outcome != admission.ScanPass {
				status = http.StatusForbidden
			}
			e := gen.UsageEvent{
				Id: ids.New(), Type: shipper.TypeScanVerdict, At: clk.Now().UTC(), Ecosystem: v.Ecosystem, Kind: "artifact",
				Purl: &v.Package, Version: &v.Version, Status: status, Cache: "miss", Bytes: v.Size, DurationMs: v.Took.Milliseconds(),
				Scanner: &v.Scanner, Outcome: &v.Outcome,
			}
			if v.Filename != "" {
				e.Filename = &v.Filename
			}
			if v.Reason != "" {
				e.Reason = &v.Reason
			}
			if len(v.Findings) > 0 {
				fs := make([]gen.ScanFinding, len(v.Findings))
				for i, f := range v.Findings {
					fs[i] = gen.ScanFinding{Severity: &f.Severity, Title: &f.Title, Description: &f.Description}
				}
				e.Findings = &fs
			}
			ship.Notice(e)
		}
	}
}

// closeAll closes listeners on a failure already being reported.
func closeAll(ls []net.Listener) {
	for _, l := range ls {
		_ = l.Close()
	}
}

// fetchBase is the engine's scanning.fetch_base_url: with scanners, the
// engine's own address (the edge never serves /_internal); without, the
// engine's default.
func fetchBase(cfg edgeconfig.Config) string {
	if len(cfg.Admission.Scanners) == 0 && cfg.Admission.FetchBaseURL == "" {
		return ""
	}
	return cfg.FetchBase()
}
