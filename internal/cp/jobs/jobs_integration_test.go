//go:build integration

package jobs_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type harness struct {
	pool  *pgxpool.Pool
	clk   *clocktest.Fake
	queue *jobs.Queue
	mu    sync.Mutex
	runs  []jobs.Job
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	return &harness{pool: pool, clk: clk, queue: jobs.NewQueue(clk, id.NewULID(clk))}
}

func (h *harness) runner(t *testing.T, kinds ...jobs.Kind) *jobs.Runner {
	t.Helper()
	r, err := jobs.NewRunner(jobs.RunnerOptions{Pool: h.pool, Clock: h.clk, Queue: h.queue, Log: slog.New(slog.DiscardHandler), Poll: time.Millisecond}, kinds...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// kind records each run and fails while fail returns an error.
func (h *harness) kind(name string, fail func(jobs.Job) error) jobs.Kind {
	return jobs.Kind{Name: name, Timeout: time.Minute, MaxAttempts: 3, Backoff: time.Second, Handle: func(_ context.Context, j jobs.Job) error {
		h.mu.Lock()
		h.runs = append(h.runs, j)
		h.mu.Unlock()
		if fail != nil {
			return fail(j)
		}
		return nil
	}}
}

func (h *harness) enqueue(t *testing.T, s jobs.Spec) {
	t.Helper()
	if err := h.queue.Enqueue(t.Context(), h.pool, s); err != nil {
		t.Fatal(err)
	}
}

func runOnce(t *testing.T, r *jobs.Runner) bool {
	t.Helper()
	ran, err := r.RunOnce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ran
}

func counts(t *testing.T, h *harness) map[string]jobs.Count {
	t.Helper()
	cs, err := jobs.Counts(t.Context(), h.pool)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]jobs.Count{}
	for _, c := range cs {
		out[c.Kind] = c
	}
	return out
}

func TestRunsAndDeletes(t *testing.T) {
	h := newHarness(t)
	r := h.runner(t, h.kind("a", nil))
	h.enqueue(t, jobs.Spec{Kind: "a", Payload: map[string]int{"n": 1}})
	h.enqueue(t, jobs.Spec{Kind: "other"}) // Not registered: never claimed.
	h.enqueue(t, jobs.Spec{Kind: "a", At: t0.Add(time.Hour)})
	if !runOnce(t, r) || runOnce(t, r) {
		t.Fatal("want exactly one due job")
	}
	var p map[string]int
	if err := json.Unmarshal(h.runs[0].Payload, &p); err != nil || p["n"] != 1 || h.runs[0].Attempt != 1 {
		t.Errorf("ran %+v", h.runs[0])
	}
	h.clk.Advance(time.Hour)
	if !runOnce(t, r) {
		t.Fatal("the delayed job did not run when due")
	}
	if c := counts(t, h); c["a"].Queued != 0 || c["other"].Queued != 1 {
		t.Errorf("counts %+v", c)
	}
}

func TestRetriesThenDies(t *testing.T) {
	h := newHarness(t)
	r := h.runner(t, h.kind("flaky", func(jobs.Job) error { return errors.New("upstream down") }))
	h.enqueue(t, jobs.Spec{Kind: "flaky"})
	for attempt, wait := range []time.Duration{0, time.Second, 2 * time.Second} {
		h.clk.Advance(wait - time.Millisecond)
		if wait > 0 && runOnce(t, r) {
			t.Fatalf("attempt %d ran before its backoff", attempt+1)
		}
		h.clk.Advance(time.Millisecond)
		if !runOnce(t, r) {
			t.Fatalf("attempt %d did not run", attempt+1)
		}
	}
	h.clk.Advance(time.Hour)
	if runOnce(t, r) {
		t.Error("a dead job ran again")
	}
	if c := counts(t, h)["flaky"]; c.Dead != 1 || c.Queued != 0 {
		t.Errorf("counts %+v", c)
	}
}

func TestKeyedJobsAreNotDuplicated(t *testing.T) {
	h := newHarness(t)
	enqueued := make(chan struct{})
	release := make(chan struct{})
	first := true
	r := h.runner(t, h.kind("sync", func(jobs.Job) error {
		if first { // While the first run is in progress, enqueue the same key again.
			first = false
			close(enqueued)
			<-release
		}
		return nil
	}))
	h.enqueue(t, jobs.Spec{Kind: "sync", Key: "osv", Payload: 1})
	h.enqueue(t, jobs.Spec{Kind: "sync", Key: "osv", Payload: 2})
	if c := counts(t, h)["sync"]; c.Queued != 1 {
		t.Fatalf("two enqueues of one key: %+v", c)
	}
	done := make(chan bool)
	go func() { ran, _ := r.RunOnce(context.Background()); done <- ran }()
	<-enqueued
	h.enqueue(t, jobs.Spec{Kind: "sync", Key: "osv", Payload: 3})
	close(release)
	<-done
	if !runOnce(t, r) {
		t.Fatal("a job enqueued again while running did not run once more")
	}
	if runOnce(t, r) {
		t.Error("ran a third time")
	}
	if got := string(h.runs[0].Payload) + string(h.runs[1].Payload); got != "23" {
		t.Errorf("payloads %q, want the latest each time", got)
	}
}

func TestExpiredLeaseRunsAgain(t *testing.T) {
	h := newHarness(t)
	r := h.runner(t, h.kind("slow", nil))
	h.enqueue(t, jobs.Spec{Kind: "slow"})
	// A worker that claims and then dies: simulate with a runner whose
	// handler blocks past its lease.
	stuck := jobs.Kind{Name: "slow", Timeout: time.Minute, MaxAttempts: 3, Backoff: time.Second, Handle: func(ctx context.Context, _ jobs.Job) error {
		h.clk.Advance(3 * time.Minute) // Lease (timeout + 1 m) expires mid-run.
		if ran, err := r.RunOnce(ctx); err != nil || !ran {
			t.Error("an expired claim was not claimed again")
		}
		return nil
	}}
	dying := h.runner(t, stuck)
	if !runOnce(t, dying) {
		t.Fatal("did not claim")
	}
	if len(h.runs) != 1 || h.runs[0].Attempt != 2 {
		t.Errorf("runs %+v", h.runs)
	}
	if c := counts(t, h)["slow"]; c.Queued != 0 {
		t.Errorf("counts %+v", c)
	}
}

// TestShutdownReleasesClaim: a job stopped by its worker shutting down is
// claimed again at once, not after its lease, and the stop is not a failure.
func TestShutdownReleasesClaim(t *testing.T) {
	h := newHarness(t)
	ctx, stop := context.WithCancel(t.Context())
	stopping := jobs.Kind{Name: "long", Timeout: 30 * time.Minute, MaxAttempts: 3, Backoff: time.Hour, Handle: func(ctx context.Context, _ jobs.Job) error {
		stop()
		<-ctx.Done()
		return ctx.Err()
	}}
	h.enqueue(t, jobs.Spec{Kind: "long", Key: "only"})
	ran, err := h.runner(t, stopping).RunOnce(ctx)
	if err != nil || !ran {
		t.Fatalf("first run: %v %v", ran, err)
	}
	if !runOnce(t, h.runner(t, h.kind("long", nil))) {
		t.Fatal("the job stopped by shutdown was not claimed again before its lease ran out")
	}
	if len(h.runs) != 1 || h.runs[0].Attempt != 2 {
		t.Errorf("runs %+v", h.runs)
	}
	if c := counts(t, h)["long"]; c.Queued != 0 || c.Dead != 0 {
		t.Errorf("counts %+v", c)
	}
}

func TestScheduleEnqueuesOncePerInterval(t *testing.T) {
	h := newHarness(t)
	k := h.kind("tick", nil)
	k.Every = 15 * time.Minute
	a, b := h.runner(t, k), h.runner(t, k)
	for _, r := range []*jobs.Runner{a, b, a} {
		if err := r.ScheduleOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if c := counts(t, h)["tick"]; c.Queued != 1 {
		t.Fatalf("after one interval: %+v", c)
	}
	for runOnce(t, a) {
	}
	h.clk.Advance(15 * time.Minute)
	if err := b.ScheduleOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	for runOnce(t, b) {
	}
	if len(h.runs) != 2 {
		t.Errorf("%d runs, want one per interval", len(h.runs))
	}
}

func TestShorterIntervalTakesEffect(t *testing.T) {
	h := newHarness(t)
	k := h.kind("tick", nil)
	k.Every = 15 * time.Minute
	if err := h.runner(t, k).ScheduleOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	for runOnce(t, h.runner(t, k)) {
	}
	k.Every = 10 * time.Second // Restarted with a shorter interval.
	r := h.runner(t, k)
	h.clk.Advance(10 * time.Second)
	if err := r.ScheduleOnce(t.Context()); err != nil { // Brings the schedule forward.
		t.Fatal(err)
	}
	h.clk.Advance(10 * time.Second)
	if err := r.ScheduleOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !runOnce(t, r) {
		t.Error("the shorter interval did not take effect")
	}
}
