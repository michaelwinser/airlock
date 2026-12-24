// Package snapsync keeps the edge's copy of the control plane's signed
// snapshot (DESIGN §4.2 "sync", ADR-3). It polls the control plane,
// verifies each snapshot before using it, never goes back to an older
// revision, and keeps the last good one on disk so the edge starts with
// the control plane down (NFR-2). Request handling reads the current
// snapshot from memory and never waits on the control plane
// (ARCH-PLANE-1).
package snapsync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/secret"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// maxSnapshot caps a snapshot's size, against a misbehaving server.
const maxSnapshot = 64 << 20

// Options configures a Syncer. All fields are required.
type Options struct {
	URL       string // the control plane's base URL
	Client    *http.Client
	Token     secret.String // the edge's token
	PublicKey ed25519.PublicKey
	Path      string        // where the last good snapshot is kept
	Interval  time.Duration // between polls
	Clock     clock.Clock
	Log       *slog.Logger
	Metrics   prometheus.Registerer
}

// state is a verified snapshot and its envelope's bytes.
type state struct {
	snap     snapshot.Snapshot
	envelope []byte
}

// Syncer holds the current snapshot.
type Syncer struct {
	opts    Options
	cur     atomic.Pointer[state]
	lastOK  atomic.Int64 // Unix nanoseconds of the last successful poll
	metrics *metrics
}

// New returns a Syncer holding the snapshot kept at opts.Path, if there is
// a valid one.
func New(opts Options) (*Syncer, error) {
	if opts.URL == "" || opts.Client == nil || opts.Token.Empty() || len(opts.PublicKey) != ed25519.PublicKeySize ||
		opts.Path == "" || opts.Interval <= 0 || opts.Clock == nil || opts.Log == nil || opts.Metrics == nil {
		return nil, errors.New("snapsync: every option is required")
	}
	s := &Syncer{opts: opts}
	m, err := newMetrics(opts.Metrics, s)
	if err != nil {
		return nil, err
	}
	s.metrics = m
	s.load()
	return s, nil
}

// load reads the kept snapshot. One that is missing starts the edge with
// none; one that does not verify (say, after a key change) is ignored,
// with a warning, until the control plane sends a good one.
func (s *Syncer) load() {
	b, err := os.ReadFile(s.opts.Path)
	if errors.Is(err, os.ErrNotExist) {
		s.opts.Log.Info("no kept snapshot: waiting for the control plane", "path", s.opts.Path)
		return
	}
	if err == nil {
		var snap snapshot.Snapshot
		if snap, err = snapshot.Open(b, s.opts.PublicKey); err == nil {
			s.set(state{snap: snap, envelope: b})
			s.opts.Log.Info("started from the kept snapshot", "revision", snap.Revision, "issued_at", snap.IssuedAt)
			return
		}
	}
	s.opts.Log.Warn("ignoring the kept snapshot", "path", s.opts.Path, obs.KeyErr, err)
}

// Current returns the snapshot in use, if there is one.
func (s *Syncer) Current() (snapshot.Snapshot, bool) {
	st := s.cur.Load()
	if st == nil {
		return snapshot.Snapshot{}, false
	}
	return st.snap, true
}

// Unregistered reports whether the snapshot in use requires registered
// projects and project is not one. With no snapshot yet nothing is
// required: the setting's default is off, and the edge has not been told
// otherwise.
func (s *Syncer) Unregistered(project string) bool {
	st := s.cur.Load()
	return st != nil && st.snap.Identity.RequireRegisteredProject && !st.snap.Identity.Registered(project)
}

// Run polls until ctx is done: at once, then every Interval. Ticking is
// real time, like the shipper's flushes; timestamps come from Clock.
func (s *Syncer) Run(ctx context.Context) {
	tick := time.NewTicker(s.opts.Interval)
	defer tick.Stop()
	for {
		if err := s.Poll(ctx); err != nil && ctx.Err() == nil {
			s.opts.Log.WarnContext(ctx, "snapshot poll failed; keeping the current snapshot", obs.KeyErr, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Results of a poll, as the fetches metric counts them.
const (
	resultUpdated   = "updated"
	resultUnchanged = "unchanged"
	resultStale     = "stale"   // an older revision than the one held: refused
	resultInvalid   = "invalid" // did not verify: refused
	resultError     = "error"   // no answer, or an unexpected one
)

// Poll fetches the snapshot once and adopts it if it is newer and
// verifies.
func (s *Syncer) Poll(ctx context.Context) error {
	result, err := s.poll(ctx)
	s.metrics.fetches.WithLabelValues(result).Inc()
	if result != resultError {
		s.lastOK.Store(s.opts.Clock.Now().UnixNano())
	}
	return err
}

func (s *Syncer) poll(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.opts.URL+"/v1/dataplane/snapshot", nil)
	if err != nil {
		return resultError, fmt.Errorf("snapshot request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+s.opts.Token.Reveal())
	held := s.cur.Load()
	if held != nil {
		req.Header.Set("If-None-Match", `"`+strconv.FormatInt(held.snap.Revision, 10)+`"`)
	}
	resp, err := s.opts.Client.Do(req)
	if err != nil {
		return resultError, fmt.Errorf("fetch snapshot: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // Read fully below; nothing to report.
	switch resp.StatusCode {
	case http.StatusNotModified:
		return resultUnchanged, nil
	case http.StatusOK:
	default:
		return resultError, fmt.Errorf("fetch snapshot: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshot+1))
	if err != nil {
		return resultError, fmt.Errorf("read snapshot: %w", err)
	}
	if len(body) > maxSnapshot {
		return resultInvalid, fmt.Errorf("snapshot is larger than %d bytes", maxSnapshot)
	}
	snap, err := snapshot.Open(body, s.opts.PublicKey)
	if err != nil {
		return resultInvalid, fmt.Errorf("refused snapshot: %w", err)
	}
	switch {
	case held != nil && snap.Revision < held.snap.Revision:
		return resultStale, fmt.Errorf("refused snapshot revision %d: older than revision %d, which this edge holds"+
			" (if the control plane's database was replaced, delete %s and restart the edge)", snap.Revision, held.snap.Revision, s.opts.Path)
	case held != nil && snap.Revision == held.snap.Revision && bytes.Equal(body, held.envelope):
		return resultUnchanged, nil
	case held != nil && snap.Revision == held.snap.Revision:
		return resultStale, fmt.Errorf("refused snapshot revision %d: it differs from the revision %d this edge holds", snap.Revision, held.snap.Revision)
	}
	if err := s.keep(body); err != nil {
		return resultError, err
	}
	s.set(state{snap: snap, envelope: body})
	s.opts.Log.InfoContext(ctx, "adopted snapshot", "revision", snap.Revision, "issued_at", snap.IssuedAt,
		"require_registered_project", snap.Identity.RequireRegisteredProject, "registered_projects", len(snap.Identity.RegisteredProjects))
	return resultUpdated, nil
}

func (s *Syncer) set(st state) {
	s.cur.Store(&st)
	s.metrics.revision.Set(float64(st.snap.Revision))
}

// keep writes the envelope to Path atomically: a temporary file, synced,
// renamed over the old one, then the directory synced.
func (s *Syncer) keep(envelope []byte) error {
	dir := filepath.Dir(s.opts.Path)
	f, err := os.CreateTemp(dir, ".snapshot-*")
	if err != nil {
		return fmt.Errorf("keep snapshot: %w", err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }() // Gone after the rename; cleanup otherwise.
	if _, err := f.Write(envelope); err != nil {
		_ = f.Close()
		return fmt.Errorf("keep snapshot: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("keep snapshot: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("keep snapshot: %w", err)
	}
	if err := os.Rename(tmp, s.opts.Path); err != nil {
		return fmt.Errorf("keep snapshot: %w", err)
	}
	d, err := os.Open(dir) //nolint:gosec // G304: the configured directory.
	if err != nil {
		return fmt.Errorf("keep snapshot: %w", err)
	}
	defer func() { _ = d.Close() }() // Read-only.
	if err := d.Sync(); err != nil {
		return fmt.Errorf("keep snapshot: %w", err)
	}
	return nil
}
