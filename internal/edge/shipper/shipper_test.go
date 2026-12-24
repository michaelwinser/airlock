package shipper_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/gateway"
	"github.com/michaelwinser/airlock/internal/edge/shipper"
	"github.com/michaelwinser/airlock/internal/edge/spool"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

// fakeSender records delivered events by ID and fails while down > 0.
type fakeSender struct {
	mu      sync.Mutex
	down    int
	calls   int
	events  map[string]gen.UsageEvent
	batches []string
}

func (f *fakeSender) Send(_ context.Context, b gen.EventBatch) (gen.IngestResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.down > 0 {
		f.down--
		return gen.IngestResult{}, errors.New("control plane down")
	}
	if f.events == nil {
		f.events = map[string]gen.UsageEvent{}
	}
	var res gen.IngestResult
	for _, e := range b.Events {
		if _, dup := f.events[e.Id]; dup {
			res.Duplicates++
			continue
		}
		f.events[e.Id] = e
		res.Accepted++
	}
	f.batches = append(f.batches, b.BatchId)
	return res, nil
}

func (f *fakeSender) cache() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for id, e := range f.events {
		out[id] = e.Cache
	}
	return out
}

type harness struct {
	dir, engineLog string
	sender         *fakeSender
	cancel         context.CancelFunc
	done           chan struct{}
	s              *shipper.Shipper
}

func start(t *testing.T, dir, engineLog string, sender *fakeSender) *harness {
	t.Helper()
	sp, err := spool.Open(spool.Options{Dir: dir, MaxBytes: 1 << 20, MaxRecords: 3, IDs: id.NewULID(clock.Real{})})
	if err != nil {
		t.Fatal(err)
	}
	s := shipper.New(shipper.Options{
		Spool: sp, Sender: sender, EngineLog: engineLog, Clock: clock.Real{},
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		JoinWindow: 300 * time.Millisecond, FlushEvery: 10 * time.Millisecond, SealAfter: 30 * time.Millisecond,
		Poll: 10 * time.Millisecond, MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(t.Context())
	h := &harness{dir: dir, engineLog: engineLog, sender: sender, cancel: cancel, done: make(chan struct{}), s: s}
	go func() { s.Run(ctx); close(h.done) }()
	t.Cleanup(h.stop)
	return h
}

func (h *harness) stop() {
	h.cancel()
	<-h.done
}

func appendLog(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func engineRequest(id string) string {
	return fmt.Sprintf(`{"event":"request","request_id":%q,"status_code":200}`, id)
}

func engineUpstream(id string) string {
	return fmt.Sprintf(`{"event":"upstream","request_id":%q,"url":"https://registry.example/x"}`, id)
}

func record(id string) gateway.Record {
	return gateway.Record{
		Time: time.Now().UTC(), RequestID: id, Project: "team-a/api", Build: "b1", Ecosystem: "npm",
		Kind: classify.KindArtifact, PURL: "pkg:npm/lodash", Version: "4.17.21", Filename: "lodash-4.17.21.tgz",
		Status: 200, Bytes: 10, DurationMS: 1.6, Outcome: gateway.OutcomeForwarded, SourceIP: "10.0.0.7", UserAgent: "npm/10",
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestJoin(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	engineLog := filepath.Join(dir, "access.jsonl")
	appendLog(t, engineLog, engineRequest("old")) // Before the edge started: ignored.
	sender := &fakeSender{}
	h := start(t, filepath.Join(dir, "spool"), engineLog, sender)
	time.Sleep(50 * time.Millisecond) // Let the follower reach the end of the log.

	appendLog(t, engineLog, engineRequest("early")) // The engine's record first.
	time.Sleep(30 * time.Millisecond)
	for _, id := range []string{"hit", "miss", "unknown", "early"} {
		_ = h.s.Write(record(id))
	}
	meta := record("metadata")
	meta.Kind = classify.KindMetadata
	refused := record("refused")
	refused.Outcome = gateway.OutcomeNoIdentity
	_ = h.s.Write(meta)
	_ = h.s.Write(refused)
	appendLog(t, engineLog, engineRequest("hit"), engineUpstream("miss"), engineUpstream("miss"), engineRequest("miss"),
		`not json`, engineRequest("metadata"))

	want := map[string]string{"hit": "hit", "miss": "miss", "unknown": "unknown", "early": "hit"}
	eventually(t, "four events", func() bool { return len(sender.cache()) == 4 })
	if diff := cmp.Diff(want, sender.cache()); diff != "" {
		t.Errorf("cache states (-want +got):\n%s", diff)
	}
	e := sender.events["hit"]
	if e.Identity == nil || *e.Identity != "team-a/api~b1" || e.DurationMs != 2 || *e.Purl != "pkg:npm/lodash" ||
		*e.SourceIp != "10.0.0.7" || e.Type != "usage.artifact" || *e.RequestId != "hit" {
		t.Errorf("event %+v", e)
	}
}

// TestOutage: while the control plane is down nothing is lost; once it is
// back every event arrives, and the spool empties.
func TestOutage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sender := &fakeSender{down: 5}
	h := start(t, dir, "", sender) // No engine log: every event is "unknown" at once.
	var ids []string
	for i := range 10 {
		ids = append(ids, fmt.Sprintf("e%02d", i))
		_ = h.s.Write(record(ids[i]))
	}
	eventually(t, "all ten delivered", func() bool { return len(sender.cache()) == 10 })
	sender.mu.Lock()
	calls := sender.calls
	sender.mu.Unlock()
	if calls <= 5 {
		t.Errorf("%d calls, want retries past the outage", calls)
	}
	eventually(t, "the spool to empty", func() bool {
		entries, _ := os.ReadDir(dir)
		return len(entries) == 0
	})
}

// TestRestart: events still pending when the edge stops are spooled, and
// the next process ships them.
func TestRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	engineLog := filepath.Join(dir, "access.jsonl")
	appendLog(t, engineLog)
	down := &fakeSender{down: 1 << 30} // Never up for the first process.
	h := start(t, filepath.Join(dir, "spool"), engineLog, down)
	for i := range 4 {
		_ = h.s.Write(record(fmt.Sprintf("r%d", i))) // No engine records: they wait for the join.
	}
	time.Sleep(50 * time.Millisecond)
	h.stop()

	up := &fakeSender{}
	start(t, filepath.Join(dir, "spool"), engineLog, up)
	eventually(t, "the first process's events", func() bool { return len(up.cache()) == 4 })
	var got []string
	for id, c := range up.cache() {
		got = append(got, id+"="+c)
	}
	sort.Strings(got)
	if diff := cmp.Diff([]string{"r0=unknown", "r1=unknown", "r2=unknown", "r3=unknown"}, got); diff != "" {
		t.Errorf("after restart (-want +got):\n%s", diff)
	}
}

// TestEngineLogRotation: a replaced log is read from its start.
func TestEngineLogRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	engineLog := filepath.Join(dir, "access.jsonl")
	appendLog(t, engineLog)
	sender := &fakeSender{}
	h := start(t, filepath.Join(dir, "spool"), engineLog, sender)
	time.Sleep(50 * time.Millisecond)
	if err := os.Rename(engineLog, engineLog+".1"); err != nil {
		t.Fatal(err)
	}
	_ = h.s.Write(record("after"))
	appendLog(t, engineLog, engineUpstream("after"), engineRequest("after"))
	eventually(t, "the event", func() bool { return len(sender.cache()) == 1 })
	if c := sender.cache()["after"]; c != "miss" {
		t.Errorf("cache %q after rotation, want miss", c)
	}
}

func TestWriteNeverBlocks(t *testing.T) {
	t.Parallel()
	sp, err := spool.Open(spool.Options{Dir: t.TempDir(), MaxBytes: 1 << 20, MaxRecords: 3, IDs: id.NewULID(clock.Real{})})
	if err != nil {
		t.Fatal(err)
	}
	s := shipper.New(shipper.Options{Spool: sp, Sender: &fakeSender{}, Clock: clock.Real{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	done := make(chan struct{})
	go func() {
		for i := range 20000 { // Not running: the inbox fills, then Write drops.
			_ = s.Write(record(fmt.Sprint(i)))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Write blocked")
	}
}

// TestBatchSize: a segment larger than the control plane's body limit
// goes in several batches (ADR-0016).
func TestBatchSize(t *testing.T) {
	t.Parallel()
	sp, err := spool.Open(spool.Options{Dir: t.TempDir(), MaxBytes: 8 << 20, MaxRecords: 3, IDs: id.NewULID(clock.Real{})})
	if err != nil {
		t.Fatal(err)
	}
	sender := &fakeSender{}
	s := shipper.New(shipper.Options{
		Spool: sp, Sender: sender, Clock: clock.Real{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		// The segment seals at its third record (MaxRecords), not by time,
		// so all three events share it however slow the machine is.
		FlushEvery: 10 * time.Millisecond, SealAfter: time.Hour, Poll: 10 * time.Millisecond,
		MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	big := strings.Repeat("x", 300<<10)
	for i := range 3 {
		s.Notice(gen.UsageEvent{Id: fmt.Sprintf("e%d", i), Type: "build.declared", At: time.Now().UTC(), Purl: &big})
	}
	eventually(t, "three large events delivered", func() bool {
		sender.mu.Lock()
		defer sender.mu.Unlock()
		return len(sender.events) == 3
	})
	sender.mu.Lock()
	defer sender.mu.Unlock()
	if len(sender.batches) < 2 || !slices.ContainsFunc(sender.batches, func(b string) bool { return strings.HasSuffix(b, ".1") }) {
		t.Errorf("batches %v: want the segment split, the second named <segment>.1", sender.batches)
	}
}
