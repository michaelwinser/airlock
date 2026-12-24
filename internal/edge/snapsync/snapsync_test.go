package snapsync_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/edge/snapsync"
	"github.com/michaelwinser/airlock/internal/shared/affected"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/rules"
	"github.com/michaelwinser/airlock/internal/shared/secret"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func key(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

// server serves whatever envelope it was last given, honoring
// If-None-Match, and records what it was sent.
type server struct {
	mu       sync.Mutex
	envelope []byte
	revision int64
	status   int  // when not 0, every answer
	always   bool // ignore If-None-Match
	inm      []string
	auth     []string
}

func (s *server) set(t *testing.T, rev int64, k ed25519.PrivateKey, require bool, projects ...string) {
	t.Helper()
	b, err := snapshot.Sign(snapshot.Snapshot{
		Schema: snapshot.Schema, Revision: rev, IssuedAt: t0,
		Identity: snapshot.Identity{Mode: snapshot.ModeAsserted, RequireRegisteredProject: require, RegisteredProjects: projects},
	}, k)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.envelope, s.revision = b, rev
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inm = append(s.inm, r.Header.Get("If-None-Match"))
	s.auth = append(s.auth, r.Header.Get("Authorization"))
	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}
	etag := `"` + strconv.FormatInt(s.revision, 10) + `-v2"` // As the control plane tags v2.
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag && !s.always {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(s.envelope)
}

func newSyncer(t *testing.T, url, path string, reg *prometheus.Registry) *snapsync.Syncer {
	t.Helper()
	s, err := snapsync.New(snapsync.Options{
		URL: url, Client: http.DefaultClient, Token: secret.New("alk_edge_t"),
		PublicKey: key(1).Public().(ed25519.PublicKey), //nolint:forcetypeassert // Always a PublicKey.
		Path:      path, Interval: time.Second, Clock: clocktest.New(t0),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func revision(t *testing.T, s *snapsync.Syncer) int64 {
	t.Helper()
	snap, ok := s.Current()
	if !ok {
		return 0
	}
	return snap.Revision
}

func TestSyncer(t *testing.T) {
	t.Parallel()
	srv := &server{}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	path := filepath.Join(t.TempDir(), "snapshot.json")
	reg := prometheus.NewRegistry()
	s := newSyncer(t, ts.URL, path, reg)
	if _, ok := s.Current(); ok || s.Unregistered("typo/api") {
		t.Fatal("a snapshot before any poll, or a requirement without one")
	}

	srv.set(t, 1, key(1), true, "team-a/api")
	steps := []struct {
		name    string
		prepare func()
		wantRev int64
		wantErr bool
	}{
		{"first", func() {}, 1, false},
		{"unchanged (304)", func() {}, 1, false},
		{"newer", func() { srv.set(t, 2, key(1), true, "team-a/api", "team-b/web") }, 2, false},
		{"older: refused", func() { srv.set(t, 1, key(1), false) }, 2, true},
		{"same revision, other content: refused", func() { srv.set(t, 2, key(1), false); srv.always = true }, 2, true},
		{"other key: refused", func() { srv.set(t, 3, key(2), false); srv.always = false }, 2, true},
		{"server error", func() { srv.status = http.StatusInternalServerError }, 2, true},
	}
	for _, st := range steps {
		st.prepare()
		err := s.Poll(t.Context())
		if (err != nil) != st.wantErr || revision(t, s) != st.wantRev {
			t.Errorf("%s: revision %d, err %v; want %d, error %v", st.name, revision(t, s), err, st.wantRev, st.wantErr)
		}
	}
	if s.Unregistered("team-b/web") || !s.Unregistered("team-b/wbe") {
		t.Error("Unregistered does not follow revision 2")
	}
	if got := srv.inm[:3]; got[0] != "" || got[1] != `"1-v2"` || got[2] != `"1-v2"` {
		t.Errorf("If-None-Match sent %q", got)
	}
	if srv.auth[0] != "Bearer alk_edge_t" {
		t.Errorf("Authorization %q", srv.auth[0])
	}
	for result, want := range map[string]float64{"updated": 2, "unchanged": 1, "stale": 2, "invalid": 1, "error": 1} {
		if got := polls(t, reg, result); got != want {
			t.Errorf("polls{result=%q} = %v, want %v", result, got, want)
		}
	}

	// A restart, with the control plane down, starts from the kept copy.
	again := newSyncer(t, ts.URL, path, prometheus.NewRegistry())
	if revision(t, again) != 2 || !again.Unregistered("typo/api") {
		t.Errorf("restart: revision %d", revision(t, again))
	}
	// A corrupt kept copy is ignored.
	if err := os.WriteFile(path, []byte(`{"snapshot":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if corrupt := newSyncer(t, ts.URL, path, prometheus.NewRegistry()); revision(t, corrupt) != 0 || corrupt.Unregistered("typo/api") {
		t.Error("a corrupt kept snapshot was used")
	}
}

func polls(t *testing.T, reg *prometheus.Registry, result string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "airlock_edge_snapshot_polls_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			if m.GetLabel()[0].GetValue() == result {
				return m.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("no polls{result=%q}", result)
	return 0
}

// v2 serves a v2 snapshot naming an advisory index, and the index, which
// it can be told to corrupt.
type v2 struct {
	mu       sync.Mutex
	envelope []byte
	index    []byte
	corrupt  bool
	queries  []string
	parts    int
}

func (s *v2) set(t *testing.T, rev int64, idx snapshot.AdvisoryIndex) {
	t.Helper()
	body, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	env, err := snapshot.Sign(snapshot.Snapshot{
		Schema: snapshot.SchemaV2, Revision: rev, IssuedAt: t0,
		Identity: snapshot.Identity{Mode: snapshot.ModeAsserted},
		Policy: &snapshot.Policy{FailMode: "closed", Rules: []rules.Rule{
			{ID: "p/mal", When: `advisories.exists(a, a.id.startsWith("MAL-"))`, Effect: rules.EffectDeny, Mode: rules.ModeEnforce, Stages: []string{rules.StageAdmission}},
		}},
		Decisions:  &snapshot.Decisions{},
		Advisories: &snapshot.PartRef{Digest: hex.EncodeToString(sum[:]), Size: int64(len(body))},
	}, key(1))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.envelope, s.index = env, body
}

func (s *v2) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.HasPrefix(r.URL.Path, "/v1/dataplane/snapshot/parts/") {
		s.parts++
		body := s.index
		if s.corrupt {
			body = append([]byte(nil), body...)
			body[0] = ' '
		}
		_, _ = w.Write(body)
		return
	}
	s.queries = append(s.queries, r.URL.RawQuery)
	_, _ = w.Write(s.envelope)
}

func TestSyncerV2(t *testing.T) {
	t.Parallel()
	srv := &v2{}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	path := filepath.Join(t.TempDir(), "snapshot.json")
	s := newSyncer(t, ts.URL, path, prometheus.NewRegistry())
	var changes int
	s.OnChange(func(snapsync.State) { changes++ })

	idx := snapshot.AdvisoryIndex{Schema: snapshot.AdvisorySchema, Packages: map[string][]snapshot.IndexedAdvisory{
		"pkg:npm/evil": {{ID: "MAL-1", Severity: "critical", Package: affected.Package{Versions: []string{"1.0.0"}}}},
	}}
	srv.set(t, 1, idx)
	srv.corrupt = true
	if err := s.Poll(t.Context()); err == nil {
		t.Fatal("an index that does not match its digest was accepted")
	}
	st, ok := s.State()
	if !ok || st.Snapshot.Revision != 1 || st.Index != nil || len(st.Rules) != 1 {
		t.Fatalf("after a bad index: %+v", st)
	}
	srv.corrupt = false
	if err := s.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	st, _ = s.State()
	if st.Index == nil || len(st.Index.Advisories("pkg:npm/evil", "1.0.0")) != 1 {
		t.Fatalf("index not adopted: %+v", st.Index)
	}
	if srv.queries[0] != "schema=airlock.snapshot%2Fv2" {
		t.Errorf("asked with %q", srv.queries[0])
	}
	// Unchanged: the index is not fetched again.
	if err := s.Poll(t.Context()); err != nil || srv.parts != 2 {
		t.Errorf("third poll: %v, %d part fetches", err, srv.parts)
	}
	if changes != 2 {
		t.Errorf("%d changes, want 2 (snapshot, then its index)", changes)
	}
	// A restart with the control plane down has both.
	again := newSyncer(t, ts.URL, path, prometheus.NewRegistry())
	if st, ok := again.State(); !ok || st.Index == nil || len(st.Rules) != 1 {
		t.Errorf("restart: %+v", st)
	}
}
