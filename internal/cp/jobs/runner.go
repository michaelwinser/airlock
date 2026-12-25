package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"

	"github.com/michaelwinser/airlock/internal/cp/jobs/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// Kind declares a job kind and how it is run (ARCH-ASYNC-3).
type Kind struct {
	Name string
	// Timeout bounds one run. The claim's lease is Timeout plus a minute:
	// a job still claimed after that is taken to have lost its worker and
	// runs again.
	Timeout time.Duration
	// MaxAttempts is how many runs a job gets; after the last failure it
	// is dead (dead-letter): kept, counted in status, never run again.
	MaxAttempts int
	// Backoff is the wait before the first retry, doubling after each
	// failure, capped at maxBackoff.
	Backoff time.Duration
	// Every, if set, schedules one job of this kind (key "schedule") at
	// that interval, the first right away.
	Every time.Duration
	// Handle does the work. It must be idempotent: delivery is at least
	// once.
	Handle func(ctx context.Context, j Job) error
}

const (
	leaseGrace = time.Minute
	// releaseTimeout bounds releasing a claim on shutdown.
	releaseTimeout = 5 * time.Second
	maxBackoff     = time.Hour
	scheduleKey    = "schedule"
)

// RunnerOptions are a Runner's dependencies.
type RunnerOptions struct {
	Pool    *pgxpool.Pool
	Clock   clock.Clock
	Queue   *Queue
	Log     *slog.Logger
	Workers int           // concurrent jobs; at least 1
	Poll    time.Duration // how often idle workers and the scheduler look for work
	Metrics prometheus.Registerer
}

// Runner runs the registered kinds' jobs and schedules.
type Runner struct {
	opts  RunnerOptions
	kinds map[string]Kind
	names []string
	runs  *prometheus.CounterVec
}

// NewRunner returns a Runner for kinds.
func NewRunner(opts RunnerOptions, kinds ...Kind) (*Runner, error) {
	r := &Runner{opts: opts, kinds: map[string]Kind{}}
	for _, k := range kinds {
		if k.Name == "" || k.Handle == nil || k.Timeout <= 0 || k.MaxAttempts < 1 || k.Backoff <= 0 {
			return nil, fmt.Errorf("job kind %q: needs a name, a handler, a timeout, attempts and a backoff", k.Name)
		}
		if _, dup := r.kinds[k.Name]; dup {
			return nil, fmt.Errorf("job kind %q registered twice", k.Name)
		}
		r.kinds[k.Name] = k
		r.names = append(r.names, k.Name)
	}
	sort.Strings(r.names)
	r.runs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "airlock_cp_jobs_total",
		Help: "Job runs, by kind and result: ok, retry (failed, will run again), dead (failed for the last time) or lost (its lease expired first).",
	}, []string{"kind", "result"})
	if opts.Metrics != nil {
		opts.Metrics.MustRegister(r.runs)
	}
	return r, nil
}

// Run works until ctx is done. Database errors are logged and retried at
// the next poll; they never stop the runner.
func (r *Runner) Run(ctx context.Context) error {
	if len(r.kinds) == 0 {
		<-ctx.Done()
		return nil
	}
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { r.loop(gctx, "schedule", r.ScheduleOnce); return nil })
	for range max(1, r.opts.Workers) {
		g.Go(func() error { r.loop(gctx, "work", r.drain); return nil })
	}
	return g.Wait() //nolint:wrapcheck // The goroutines return nil.
}

func (r *Runner) loop(ctx context.Context, what string, step func(context.Context) error) {
	t := time.NewTicker(r.opts.Poll)
	defer t.Stop()
	for {
		if err := step(ctx); err != nil && ctx.Err() == nil {
			r.opts.Log.WarnContext(ctx, "jobs: "+what+" failed; retrying", obs.KeyErr, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// drain runs due jobs until there are none.
func (r *Runner) drain(ctx context.Context) error {
	for ctx.Err() == nil {
		ran, err := r.RunOnce(ctx)
		if err != nil || !ran {
			return err
		}
	}
	return nil
}

// RunOnce claims and runs one due job; ran is false if none was due.
func (r *Runner) RunOnce(ctx context.Context) (ran bool, err error) {
	now := r.opts.Clock.Now().UTC()
	q := query.New(r.opts.Pool)
	row, err := q.Claim(ctx, query.ClaimParams{LockedUntil: ts(now.Add(r.lease())), Now: ts(now), Kinds: r.names})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("claim job: %w", err)
	}
	j := Job{ID: postgres.ULID(row.ID), Kind: row.Kind, Key: row.Key.String, Payload: row.Payload, Attempt: int(row.Attempts)}
	k := r.kinds[j.Kind]
	herr := r.handle(ctx, k, j)
	if herr != nil && ctx.Err() != nil {
		// Shutting down stopped the job: not its failure. Release the claim
		// so that another worker (or this one, restarted) runs it now,
		// rather than after the lease, which is as long as the longest
		// kind's timeout.
		return true, r.release(context.WithoutCancel(ctx), j, row)
	}
	return true, r.finish(context.WithoutCancel(ctx), k, j, row, herr)
}

func (r *Runner) release(ctx context.Context, j Job, row query.ClaimRow) error {
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	if _, err := query.New(r.opts.Pool).Release(ctx, query.ReleaseParams{JobID: row.ID, Attempt: row.Attempts, Now: ts(r.opts.Clock.Now().UTC())}); err != nil {
		return fmt.Errorf("release job %s on shutdown: %w", j.ID, err)
	}
	return nil
}

// lease is the longest claim any kind needs. Claims are per poll, not per
// kind, so all kinds share the longest lease.
func (r *Runner) lease() time.Duration {
	var d time.Duration
	for _, k := range r.kinds {
		d = max(d, k.Timeout)
	}
	return d + leaseGrace
}

func (r *Runner) handle(ctx context.Context, k Kind, j Job) (err error) {
	hctx, cancel := context.WithTimeout(ctx, k.Timeout)
	defer cancel()
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v", v)
		}
	}()
	return k.Handle(hctx, j)
}

func (r *Runner) finish(ctx context.Context, k Kind, j Job, row query.ClaimRow, herr error) error {
	now := r.opts.Clock.Now().UTC()
	q := query.New(r.opts.Pool)
	log := r.opts.Log.With("job", j.ID, "kind", j.Kind, "attempt", j.Attempt)
	if herr == nil {
		ok, err := q.Complete(ctx, query.CompleteParams{JobID: row.ID, Attempt: row.Attempts, Now: ts(now)})
		if err != nil {
			return fmt.Errorf("complete job %s: %w", j.ID, err)
		}
		r.count(k.Name, ok, "ok", log)
		return nil
	}
	msg := herr.Error()
	if j.Attempt >= k.MaxAttempts {
		n, err := q.Bury(ctx, query.BuryParams{JobID: row.ID, Attempt: row.Attempts, LastError: text(msg), Now: ts(now)})
		if err != nil {
			return fmt.Errorf("bury job %s: %w", j.ID, err)
		}
		if r.count(k.Name, n > 0, "dead", log) {
			log.ErrorContext(ctx, "job failed for the last time; it will not run again", obs.KeyErr, herr)
		}
		return nil
	}
	wait := backoff(k.Backoff, j.Attempt)
	n, err := q.Retry(ctx, query.RetryParams{JobID: row.ID, Attempt: row.Attempts, RunAt: ts(now.Add(wait)), LastError: text(msg), Now: ts(now)})
	if err != nil {
		return fmt.Errorf("retry job %s: %w", j.ID, err)
	}
	if r.count(k.Name, n > 0, "retry", log) {
		log.WarnContext(ctx, "job failed; will retry", obs.KeyErr, herr, "retry_in", wait.String())
	}
	return nil
}

// count records a run's result, or "lost" if the claim had expired; it
// reports whether the claim held.
func (r *Runner) count(kind string, held bool, result string, log *slog.Logger) bool {
	if !held {
		result = "lost"
		log.Warn("job outlived its lease; another worker may have run it again")
	}
	r.runs.WithLabelValues(kind, result).Inc()
	return held
}

// backoff is base doubled for each failure after the first, capped.
func backoff(base time.Duration, attempt int) time.Duration {
	d := base
	for i := 1; i < attempt && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

// ScheduleOnce enqueues each periodic kind whose time has come, if this
// replica holds the scheduler lock (ARCH-ASYNC-2). Missed intervals are
// not caught up: one job runs, then the next is an interval later.
func (r *Runner) ScheduleOnce(ctx context.Context) error {
	var periodic []string
	for _, n := range r.names {
		if r.kinds[n].Every > 0 {
			periodic = append(periodic, n)
		}
	}
	if len(periodic) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, r.opts.Pool, func(tx pgx.Tx) error { //nolint:wrapcheck // Wrapped inside.
		leader, err := query.New(tx).LockScheduler(ctx)
		if err != nil {
			return fmt.Errorf("lock scheduler: %w", err)
		}
		if !leader {
			return nil
		}
		return r.schedule(ctx, tx, periodic)
	})
}

// schedule enqueues the due periodic kinds, holding the scheduler lock.
func (r *Runner) schedule(ctx context.Context, tx pgx.Tx, periodic []string) error {
	q := query.New(tx)
	now := r.opts.Clock.Now().UTC()
	for _, n := range periodic {
		if err := q.EnsureSchedule(ctx, query.EnsureScheduleParams{Name: n, NextAt: ts(now), Latest: ts(now.Add(r.kinds[n].Every))}); err != nil {
			return fmt.Errorf("schedule %s: %w", n, err)
		}
	}
	due, err := q.DueSchedules(ctx, query.DueSchedulesParams{Now: ts(now), Names: periodic})
	if err != nil {
		return fmt.Errorf("read schedules: %w", err)
	}
	for _, n := range due {
		if err := r.opts.Queue.Enqueue(ctx, tx, Spec{Kind: n, Key: scheduleKey}); err != nil {
			return err
		}
		if err := q.SetScheduleNext(ctx, query.SetScheduleNextParams{Name: n, NextAt: ts(now.Add(r.kinds[n].Every))}); err != nil {
			return fmt.Errorf("schedule %s: %w", n, err)
		}
	}
	return nil
}
