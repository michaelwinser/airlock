// Package shipper turns the gateway's request records into usage events
// and delivers them to the control plane (DESIGN §4.2, §8.2), never on
// the request path (ARCH-PLANE-1).
//
// Records arrive through Write, which never blocks. Artifact fetches the
// gateway forwarded become events, keyed by the request ID. Each waits up
// to JoinWindow for the engine's access-log record of the same request
// (the gateway sends the ID as X-Request-Id) to learn whether it was a
// cache hit or a miss; without one it is shipped as "unknown". Events are
// appended to the spool, and a sender ships sealed segments, oldest
// first, until the control plane accepts each.
//
// Delivery is at least once, and the control plane deduplicates. Events
// still waiting for their join, or in memory between flushes, are lost if
// the process dies: at most JoinWindow plus FlushEvery of them. A full
// spool drops new events (counted) rather than block package clients.
package shipper

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/gateway"
	"github.com/michaelwinser/airlock/internal/edge/spool"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// EventsSchema is the event schema the shipper sends.
const EventsSchema = "airlock.events/v1"

// TypeAdmissionNotice is admission's verdict on a version the engine
// fetched for the first time, which the control plane records in its
// catalog and decides (DESIGN §7.4).
const TypeAdmissionNotice = "admission.notice"

// TypeScanVerdict is one scanner's verdict on an artifact admission had
// it scan (M7, DESIGN §7.6).
const TypeScanVerdict = "scan.verdict"

// MaxBatch is the most events in one delivery: the control plane's limit.
const MaxBatch = 500

// Cache states in events.
const (
	cacheHit     = "hit"
	cacheMiss    = "miss"
	cacheUnknown = "unknown"
)

// Options configure a Shipper. Spool, Sender, Clock and Log are required.
type Options struct {
	Spool  *spool.Spool
	Sender Sender
	// EngineLog is the engine's access log; empty means cache hits and
	// misses are not known.
	EngineLog string
	Clock     clock.Clock
	Log       *slog.Logger
	Metrics   prometheus.Registerer // nil registers none

	// Timing; zero means the default.
	JoinWindow time.Duration // default 5s
	FlushEvery time.Duration // default 200ms: how often events reach the spool
	SealAfter  time.Duration // default 1s: the most an event waits in an open segment
	Poll       time.Duration // default 100ms: engine log and empty-spool polling
	MinBackoff time.Duration // default 1s
	MaxBackoff time.Duration // default 30s
}

// Shipper is a gateway.RecordSink.
type Shipper struct {
	opts    Options
	in      chan gateway.Record
	notices chan gen.UsageEvent
	results chan cacheResult
	m       metrics
	wg      sync.WaitGroup
}

var _ gateway.RecordSink = (*Shipper)(nil)

// inbox bounds records waiting for the join loop; past it, Write drops.
const inbox = 10000

// New returns a Shipper; call Run to start it.
func New(opts Options) *Shipper {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&opts.JoinWindow, 5*time.Second)
	def(&opts.FlushEvery, 200*time.Millisecond)
	def(&opts.SealAfter, time.Second)
	def(&opts.Poll, 100*time.Millisecond)
	def(&opts.MinBackoff, time.Second)
	def(&opts.MaxBackoff, 30*time.Second)
	return &Shipper{
		opts:    opts,
		in:      make(chan gateway.Record, inbox),
		notices: make(chan gen.UsageEvent, inbox),
		results: make(chan cacheResult, inbox),
		m:       newMetrics(opts.Metrics),
	}
}

// Write implements gateway.RecordSink. It never blocks.
func (s *Shipper) Write(rec gateway.Record) error {
	if !shippable(rec) {
		return nil
	}
	select {
	case s.in <- rec:
	default:
		s.m.events.WithLabelValues("dropped").Inc()
	}
	return nil
}

// Notice ships an event that is not a request record, such as
// admission.notice. It never blocks.
func (s *Shipper) Notice(e gen.UsageEvent) {
	select {
	case s.notices <- e:
	default:
		s.m.events.WithLabelValues("dropped").Inc()
	}
}

// shippable reports whether a record is usage: an artifact the gateway
// forwarded to the engine. Metadata requests are summarized later
// (usage.metadata.rollup); refusals are in the request log and metrics.
func shippable(rec gateway.Record) bool {
	return rec.Outcome == gateway.OutcomeForwarded && rec.Kind == classify.KindArtifact
}

// Run ships until ctx is done, then writes pending events to the spool.
func (s *Shipper) Run(ctx context.Context) {
	if s.opts.EngineLog != "" {
		f := &follower{path: s.opts.EngineLog, poll: s.opts.Poll, log: s.opts.Log, now: s.opts.Clock.Now, emit: s.result}
		s.wg.Go(func() { f.run(ctx) })
	}
	s.wg.Go(func() { s.send(ctx) })
	s.join(ctx)
	s.wg.Wait()
}

func (s *Shipper) result(r cacheResult) {
	select {
	case s.results <- r:
	default: // The join loop is behind; that request's event will say "unknown".
	}
}

type pending struct {
	rec      gateway.Record
	deadline time.Time
}

type early struct {
	miss bool
	at   time.Time
}

// joiner pairs records with engine results; one goroutine owns it.
type joiner struct {
	s             *Shipper
	waiting       map[string]pending // records waiting for their engine result
	results       map[string]early   // engine results that came before their record
	ready         [][]byte           // events for the next spool append
	unsealedSince time.Time          // first append since the last seal
}

// join runs the joiner until ctx is done.
func (s *Shipper) join(ctx context.Context) {
	j := &joiner{s: s, waiting: map[string]pending{}, results: map[string]early{}}
	tick := time.NewTicker(s.opts.FlushEvery)
	defer tick.Stop()
	for {
		select {
		case rec := <-s.in:
			j.record(rec)
		case e := <-s.notices:
			j.add(e)
		case r := <-s.results:
			j.result(r)
		case <-tick.C:
			j.expire()
			j.flush(ctx, false)
		case <-ctx.Done():
			j.drain()
			j.flush(ctx, true)
			return
		}
	}
}

func (j *joiner) record(rec gateway.Record) {
	if j.s.opts.EngineLog == "" {
		j.emit(rec, cacheUnknown)
		return
	}
	if r, ok := j.results[rec.RequestID]; ok {
		delete(j.results, rec.RequestID)
		j.emit(rec, cacheState(r.miss))
		return
	}
	j.waiting[rec.RequestID] = pending{rec: rec, deadline: j.s.opts.Clock.Now().Add(j.s.opts.JoinWindow)}
}

func (j *joiner) result(r cacheResult) {
	if p, ok := j.waiting[r.requestID]; ok {
		delete(j.waiting, r.requestID)
		j.emit(p.rec, cacheState(r.miss))
		return
	}
	j.results[r.requestID] = early{miss: r.miss, at: j.s.opts.Clock.Now()}
}

// expire ships records whose engine result did not come in time, and
// forgets results for requests that are not usage.
func (j *joiner) expire() {
	now := j.s.opts.Clock.Now()
	for id, p := range j.waiting {
		if !now.Before(p.deadline) {
			delete(j.waiting, id)
			j.emit(p.rec, cacheUnknown)
		}
	}
	for id, r := range j.results {
		if now.Sub(r.at) > 2*j.s.opts.JoinWindow {
			delete(j.results, id)
		}
	}
	j.s.m.waiting.Set(float64(len(j.waiting)))
}

// drain emits everything still in memory, on shutdown.
func (j *joiner) drain() {
	for len(j.s.in) > 0 {
		j.emit(<-j.s.in, cacheUnknown)
	}
	for _, p := range j.waiting {
		j.emit(p.rec, cacheUnknown)
	}
	for len(j.s.notices) > 0 {
		j.add(<-j.s.notices)
	}
}

func (j *joiner) emit(rec gateway.Record, cache string) {
	j.add(event(rec, cache))
}

func (j *joiner) add(e gen.UsageEvent) {
	b, err := json.Marshal(e)
	if err != nil { // Not reachable: the event is plain data.
		j.s.m.events.WithLabelValues("dropped").Inc()
		return
	}
	j.ready = append(j.ready, b)
}

// flush appends ready events to the spool, and seals the open segment
// once it is SealAfter old (or when asked).
func (j *joiner) flush(ctx context.Context, seal bool) {
	now := j.s.opts.Clock.Now()
	if len(j.ready) > 0 {
		if err := j.s.opts.Spool.Append(j.ready); err != nil {
			j.s.m.events.WithLabelValues("dropped").Add(float64(len(j.ready)))
			if !errors.Is(err, spool.ErrFull) {
				j.s.opts.Log.ErrorContext(ctx, "spool write failed; events dropped", obs.KeyErr, err)
			}
		} else {
			j.s.m.events.WithLabelValues("spooled").Add(float64(len(j.ready)))
			if j.unsealedSince.IsZero() {
				j.unsealedSince = now
			}
		}
		j.ready = j.ready[:0]
	}
	if j.unsealedSince.IsZero() || (!seal && now.Sub(j.unsealedSince) < j.s.opts.SealAfter) {
		return
	}
	if err := j.s.opts.Spool.Seal(); err != nil {
		j.s.opts.Log.ErrorContext(ctx, "spool seal failed", obs.KeyErr, err)
	}
	j.unsealedSince = time.Time{}
}

func cacheState(miss bool) string {
	if miss {
		return cacheMiss
	}
	return cacheHit
}

// event is the airlock.events/v1 form of a record.
func event(rec gateway.Record, cache string) gen.UsageEvent {
	opt := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	e := gen.UsageEvent{
		Id: rec.RequestID, Type: "usage.artifact", At: rec.Time, Ecosystem: rec.Ecosystem, Kind: string(rec.Kind),
		Purl: opt(rec.PURL), Version: opt(rec.Version), Filename: opt(rec.Filename),
		Status: rec.Status, Cache: cache, Bytes: rec.Bytes, DurationMs: int64(math.Round(rec.DurationMS)),
		SourceIp: opt(rec.SourceIP), UserAgent: opt(rec.UserAgent), RequestId: opt(rec.RequestID),
	}
	if !rec.Anonymous && rec.Project != "" {
		e.Identity = opt(identity.Identity{Project: rec.Project, Build: rec.Build}.String())
	}
	if rec.Kind == classify.KindArtifact && rec.Status == http.StatusOK && rec.Filename != "" && len(rec.Path) < maxPath {
		e.Path = opt(rec.Path) // Where a rescan fetches it from (DESIGN §7.6).
	}
	return e
}

// maxPath is the longest path events carry; the request log cuts longer
// ones, which then no longer name the artifact.
const maxPath = 2048
