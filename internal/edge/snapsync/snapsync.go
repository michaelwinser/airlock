// Package snapsync keeps the edge's copy of the control plane's signed
// snapshot (DESIGN §4.2 "sync", §7.4, ADR-3). It polls the control plane
// for airlock.snapshot/v2, verifies each snapshot before using it, never
// goes back to an older revision, and keeps the last good one on disk so
// the edge starts with the control plane down (NFR-2). A control plane
// from before M4 answers with v1, which carries no policy (N-1 skew).
//
// The snapshot names its advisory index by digest; the syncer fetches the
// index when the digest changes, checks it against the digest, and keeps
// it beside the snapshot. Until it has the index the snapshot names, it
// keeps using the one it had.
//
// Request handling reads the current state from memory and never waits on
// the control plane (ARCH-PLANE-1).
//
// Failure behavior (ARCH-FAIL-1): each poll and index fetch is bounded by
// the HTTP client's timeout. A failed poll keeps the current snapshot and
// is retried at the next interval; how long ago the control plane last
// answered is in Fresh and in a metric.
package snapsync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/secret"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// maxSnapshot caps a snapshot's size, and maxIndex the advisory index's,
// against a misbehaving server.
const (
	maxSnapshot = 64 << 20
	maxIndex    = 512 << 20
)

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

// State is a verified snapshot with what the edge derives from it: its
// rules, compiled, and the advisory index it names (or the last one
// fetched, until that arrives).
type State struct {
	Snapshot snapshot.Snapshot
	Rules    []*rules.Compiled
	Index    *snapshot.AdvisoryIndex // nil before the first is fetched
	IndexOf  string                  // the digest of Index
	envelope []byte
}

// Syncer holds the current snapshot.
type Syncer struct {
	opts      Options
	cur       atomic.Pointer[State]
	lastOK    atomic.Int64 // Unix nanoseconds of the last successful poll
	metrics   *metrics
	listeners []func(State)
}

// OnChange registers f to be called, from the syncer's goroutine, with
// each new state: at start with the kept one, and whenever the snapshot or
// its index changes. Register before Run.
func (s *Syncer) OnChange(f func(State)) {
	s.listeners = append(s.listeners, f)
	if st := s.cur.Load(); st != nil {
		f(*st)
	}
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
			st := s.derive(snap, b, nil)
			if ref := snap.Advisories; ref != nil {
				if idx, err := s.loadIndex(ref.Digest); err == nil {
					st.Index, st.IndexOf = idx, ref.Digest
				} else if !errors.Is(err, os.ErrNotExist) {
					s.opts.Log.Warn("ignoring the kept advisory index", "path", s.indexPath(), obs.KeyErr, err)
				}
			}
			s.set(st)
			s.opts.Log.Info("started from the kept snapshot", "revision", snap.Revision, "issued_at", snap.IssuedAt, "schema", snap.Schema)
			return
		}
	}
	s.opts.Log.Warn("ignoring the kept snapshot", "path", s.opts.Path, obs.KeyErr, err)
}

// derive compiles a snapshot's rules. A rule this edge cannot compile,
// say one from a newer control plane, stands in as one that fails every
// evaluation, so it refuses rather than admits (ARCH-FAIL-2). The index
// carries over from prev until the snapshot's own is fetched.
func (s *Syncer) derive(snap snapshot.Snapshot, envelope []byte, prev *State) State {
	st := State{Snapshot: snap, envelope: envelope}
	if snap.Policy != nil {
		var errs []error
		st.Rules, errs = rules.CompileAll(snap.Policy.Rules)
		for _, err := range errs {
			s.opts.Log.Error("a policy rule does not compile on this edge: it refuses what it applies to until the edge is upgraded", obs.KeyErr, err)
		}
	}
	if prev != nil {
		st.Index, st.IndexOf = prev.Index, prev.IndexOf
	}
	return st
}

// State returns the state in use, if there is one.
func (s *Syncer) State() (State, bool) {
	st := s.cur.Load()
	if st == nil {
		return State{}, false
	}
	return *st, true
}

// Fresh reports whether the control plane answered a poll within maxAge.
func (s *Syncer) Fresh(maxAge time.Duration) bool {
	last := s.lastOK.Load()
	return last != 0 && s.opts.Clock.Now().Sub(time.Unix(0, last)) <= maxAge
}

// Current returns the snapshot in use, if there is one.
func (s *Syncer) Current() (snapshot.Snapshot, bool) {
	st := s.cur.Load()
	if st == nil {
		return snapshot.Snapshot{}, false
	}
	return st.Snapshot, true
}

// Unregistered reports whether the snapshot in use requires registered
// projects and project is not one. With no snapshot yet nothing is
// required: the setting's default is off, and the edge has not been told
// otherwise.
func (s *Syncer) Unregistered(project string) bool {
	st := s.cur.Load()
	return st != nil && st.Snapshot.Identity.RequireRegisteredProject && !st.Snapshot.Identity.Registered(project)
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
	result, err := s.pollSnapshot(ctx)
	if result == resultError || result == resultInvalid {
		return result, err
	}
	if ierr := s.syncIndex(ctx); ierr != nil {
		return resultError, errors.Join(err, ierr)
	}
	return result, err
}

func (s *Syncer) pollSnapshot(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.opts.URL+"/v1/dataplane/snapshot?schema="+url.QueryEscape(snapshot.SchemaV2), nil)
	if err != nil {
		return resultError, fmt.Errorf("snapshot request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+s.opts.Token.Reveal())
	held := s.cur.Load()
	if held != nil {
		req.Header.Set("If-None-Match", etag(held.Snapshot))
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
	case held != nil && snap.Revision < held.Snapshot.Revision:
		return resultStale, fmt.Errorf("refused snapshot revision %d: older than revision %d, which this edge holds"+
			" (if the control plane's database was replaced, delete %s and restart the edge)", snap.Revision, held.Snapshot.Revision, s.opts.Path)
	case held != nil && snap.Revision == held.Snapshot.Revision && bytes.Equal(body, held.envelope):
		return resultUnchanged, nil
	case held != nil && snap.Revision == held.Snapshot.Revision && snap.Schema == held.Snapshot.Schema:
		return resultStale, fmt.Errorf("refused snapshot revision %d: it differs from the revision %d this edge holds", snap.Revision, held.Snapshot.Revision)
	}
	// The same revision in the other schema is adopted: the control plane
	// was upgraded (v1 to v2) or rolled back (v2 to v1).
	if err := keepFile(s.opts.Path, body); err != nil {
		return resultError, err
	}
	st := s.derive(snap, body, held)
	s.set(st)
	s.opts.Log.InfoContext(ctx, "adopted snapshot", "revision", snap.Revision, "issued_at", snap.IssuedAt, "schema", snap.Schema,
		"require_registered_project", snap.Identity.RequireRegisteredProject, "registered_projects", len(snap.Identity.RegisteredProjects),
		"policy", snap.Policy != nil, "denied", denied(snap))
	if snap.Schema == snapshot.SchemaV1 {
		s.opts.Log.WarnContext(ctx, "the control plane sends snapshot v1, from before policy (M4): this edge enforces no policy until it is upgraded")
	}
	return resultUpdated, nil
}

func denied(snap snapshot.Snapshot) int {
	if snap.Decisions == nil {
		return 0
	}
	return len(snap.Decisions.Denied)
}

// etag is the ETag the control plane gives a snapshot: its revision, with
// "-v2" for the v2 form. An edge holding v1 thus never matches v2.
func etag(snap snapshot.Snapshot) string {
	tag := strconv.FormatInt(snap.Revision, 10)
	if snap.Schema == snapshot.SchemaV2 {
		tag += "-v2"
	}
	return `"` + tag + `"`
}

// set makes st current and tells the listeners.
func (s *Syncer) set(st State) {
	s.cur.Store(&st)
	s.metrics.revision.Set(float64(st.Snapshot.Revision))
	s.metrics.rules.Set(float64(len(st.Rules)))
	switch st.Snapshot.Schema {
	case snapshot.SchemaV1:
		s.metrics.schema.Set(1)
	case snapshot.SchemaV2:
		s.metrics.schema.Set(2)
	}
	for _, f := range s.listeners {
		f(st)
	}
}

// syncIndex fetches the advisory index the current snapshot names, if it
// is not the one held, checks it against the signed digest, keeps it and
// adopts it.
func (s *Syncer) syncIndex(ctx context.Context) error {
	held := s.cur.Load()
	if held == nil || held.Snapshot.Advisories == nil || held.Snapshot.Advisories.Digest == held.IndexOf {
		return nil
	}
	ref := *held.Snapshot.Advisories
	body, err := s.fetchPart(ctx, ref)
	if err != nil {
		s.metrics.index.WithLabelValues(resultError).Inc()
		return err
	}
	idx, err := parseIndex(body)
	if err != nil {
		s.metrics.index.WithLabelValues(resultInvalid).Inc()
		return err
	}
	if err := keepFile(s.indexPath(), body); err != nil {
		return err
	}
	st := *held
	st.Index, st.IndexOf = idx, ref.Digest
	s.set(st)
	s.metrics.index.WithLabelValues(resultUpdated).Inc()
	s.opts.Log.InfoContext(ctx, "adopted advisory index", "digest", ref.Digest, "bytes", len(body), "packages", len(idx.Packages))
	return nil
}

func (s *Syncer) fetchPart(ctx context.Context, ref snapshot.PartRef) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.opts.URL+"/v1/dataplane/snapshot/parts/"+url.PathEscape(ref.Digest), nil)
	if err != nil {
		return nil, fmt.Errorf("advisory index request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+s.opts.Token.Reveal())
	resp, err := s.opts.Client.Do(req) // The transport asks for gzip and decompresses it.
	if err != nil {
		return nil, fmt.Errorf("fetch advisory index: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // Read fully below; nothing to report.
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch advisory index %s: HTTP %d", ref.Digest, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIndex+1))
	if err != nil {
		return nil, fmt.Errorf("read advisory index: %w", err)
	}
	if len(body) > maxIndex {
		return nil, fmt.Errorf("advisory index is larger than %d bytes", maxIndex)
	}
	if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != ref.Digest {
		return nil, fmt.Errorf("refused advisory index: its SHA-256 is not the %s the snapshot names", ref.Digest)
	}
	return body, nil
}

func parseIndex(body []byte) (*snapshot.AdvisoryIndex, error) {
	var idx snapshot.AdvisoryIndex
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, fmt.Errorf("refused advisory index: %w", err)
	}
	if idx.Schema != snapshot.AdvisorySchema {
		return nil, fmt.Errorf("refused advisory index: schema %q (this edge reads %s)", idx.Schema, snapshot.AdvisorySchema)
	}
	return &idx, nil
}

// indexPath keeps the advisory index beside the snapshot.
func (s *Syncer) indexPath() string { return s.opts.Path + ".advisories" }

// loadIndex reads the kept index, if it is the one digest names.
func (s *Syncer) loadIndex(digest string) (*snapshot.AdvisoryIndex, error) {
	body, err := os.ReadFile(s.indexPath())
	if err != nil {
		return nil, err //nolint:wrapcheck // Tested with errors.Is; logged with the path.
	}
	if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != digest {
		return nil, errors.New("it is not the index the kept snapshot names")
	}
	return parseIndex(body)
}

// keepFile writes body to path atomically: a temporary file, synced,
// renamed over the old one, then the directory synced.
func keepFile(path string, body []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".snapshot-*")
	if err != nil {
		return fmt.Errorf("keep snapshot: %w", err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }() // Gone after the rename; cleanup otherwise.
	if _, err := f.Write(body); err != nil {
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
	if err := os.Rename(tmp, path); err != nil {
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
