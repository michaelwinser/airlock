package archive

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/oklog/ulid/v2"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
)

// rehydrateAttempts is the load job's MaxAttempts: after the last, the
// month is marked failed.
const rehydrateAttempts = 3

// copyBatch is how many rows a load sends at a time.
const copyBatch = 5000

// Table is the table a month is rehydrated into. It is not a partition
// of usage_events: rehydrated events are not hot, and nothing but a
// query that names the table sees them.
func Table(month time.Time) string { return "ledger.rehydrated_" + month.Format("2006_01") }

type rehydratePayload struct {
	Month string `json:"month"` // YYYY-MM
}

// Segments implements ledger.Archive.
func (a *Archiver) Segments(ctx context.Context) ([]ledger.Segment, error) {
	q := query.New(a.opts.Pool)
	rows, err := q.ArchiveSegments(ctx)
	if err != nil {
		return nil, fmt.Errorf("list archive segments: %w", err)
	}
	rehyd, err := q.Rehydrations(ctx)
	if err != nil {
		return nil, fmt.Errorf("list rehydrations: %w", err)
	}
	byPeriod := map[time.Time]*ledger.Rehydration{}
	for _, r := range rehyd {
		byPeriod[r.Period.Time] = rehydrationOf(r)
	}
	out := make([]ledger.Segment, len(rows))
	for i, r := range rows {
		out[i] = segmentOf(r)
		out[i].Rehydrated = byPeriod[r.Period.Time]
	}
	return out, nil
}

func segmentOf(r query.LedgerArchiveSegment) ledger.Segment {
	return ledger.Segment{Period: r.Period.Time, Key: r.Key, Rows: r.Rows, Bytes: r.Bytes, SHA256: r.Sha256, ArchivedAt: r.ArchivedAt.Time}
}

func rehydrationOf(r query.LedgerRehydration) *ledger.Rehydration {
	return &ledger.Rehydration{
		State: r.State, Table: Table(r.Period.Time), Rows: r.Rows, Error: r.Error, By: r.RequestedBy,
		RequestedAt: r.RequestedAt.Time, ReadyAt: r.ReadyAt.Time, ExpiresAt: r.ExpiresAt.Time,
	}
}

// Rehydrate implements ledger.Archive.
func (a *Archiver) Rehydrate(ctx context.Context, actor string, month time.Time, ttl time.Duration) (ledger.Segment, error) {
	if ttl <= 0 || ttl > ledger.MaxRehydrateTTL {
		return ledger.Segment{}, fmt.Errorf("keep a rehydrated month 1 to 30 days, not %s", ttl)
	}
	now := a.opts.Clock.Now().UTC()
	var out ledger.Segment
	err := pgx.BeginFunc(ctx, a.opts.Pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		seg, err := q.ArchiveSegment(ctx, date(month))
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%s: %w", month.Format("2006-01"), ledger.ErrNotArchived)
		}
		if err != nil {
			return fmt.Errorf("read segment: %w", err)
		}
		load, err := q.RequestRehydration(ctx, query.RequestRehydrationParams{
			Period: date(month), RequestedBy: actor, RequestedAt: ts(now), ExpiresAt: ts(now.Add(ttl)),
		})
		if err != nil {
			return fmt.Errorf("record rehydration: %w", err)
		}
		if load {
			if err := a.opts.Queue.Enqueue(ctx, tx, jobs.Spec{Kind: KindRehydrate, Key: month.Format("2006-01"), Payload: rehydratePayload{Month: month.Format("2006-01")}}); err != nil {
				return err //nolint:wrapcheck // Says what failed.
			}
		}
		r, err := q.Rehydration(ctx, date(month))
		if err != nil {
			return fmt.Errorf("read rehydration: %w", err)
		}
		out = segmentOf(seg)
		out.Rehydrated = rehydrationOf(r)
		return audit.Write(ctx, tx, audit.Entry{
			ID: a.opts.IDs.New(), At: now, Actor: actor, Action: "ledger.rehydrate", Target: "ledger:" + month.Format("2006-01"), After: out.Rehydrated,
		})
	})
	if err != nil {
		return ledger.Segment{}, err //nolint:wrapcheck // Says what failed.
	}
	return out, nil
}

// load is the rehydrate job: it fetches the month's file, checks it
// against the segment, and loads it into the month's table in one
// transaction, so the table is complete or absent.
func (a *Archiver) load(ctx context.Context, j jobs.Job) error {
	var p rehydratePayload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return fmt.Errorf("%s payload: %w", KindRehydrate, err)
	}
	month, err := time.Parse("2006-01", p.Month)
	if err != nil {
		return fmt.Errorf("%s payload: %w", KindRehydrate, err)
	}
	q := query.New(a.opts.Pool)
	seg, err := q.ArchiveSegment(ctx, date(month))
	if err != nil {
		return fmt.Errorf("read segment %s: %w", p.Month, err)
	}
	if err := a.setState(ctx, month, ledger.RehydrateLoading, 0, ""); err != nil {
		return err
	}
	rows, err := a.loadSegment(ctx, month, seg)
	if err != nil {
		if j.Attempt >= rehydrateAttempts {
			return a.setState(ctx, month, ledger.RehydrateFailed, 0, err.Error())
		}
		return err
	}
	return a.setState(ctx, month, ledger.RehydrateReady, rows, "")
}

func (a *Archiver) setState(ctx context.Context, month time.Time, state string, rows int64, reason string) error {
	p := query.SetRehydrationStateParams{Period: date(month), State: state, Rows: rows, Error: reason}
	if state == ledger.RehydrateReady {
		p.ReadyAt = ts(a.opts.Clock.Now().UTC())
	}
	if err := query.New(a.opts.Pool).SetRehydrationState(ctx, p); err != nil {
		return fmt.Errorf("record rehydration %s: %w", state, err)
	}
	return nil
}

func (a *Archiver) loadSegment(ctx context.Context, month time.Time, seg query.LedgerArchiveSegment) (int64, error) {
	f, size, sum, err := a.fetch(ctx, seg.Key)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	if size != seg.Bytes || sum != seg.Sha256 {
		return 0, fmt.Errorf("%s is not the file the sweep recorded: %d bytes with SHA-256 %s, not %d (%s)", seg.Key, size, sum, seg.Bytes, seg.Sha256)
	}
	var loaded int64
	err = pgx.BeginFunc(ctx, a.opts.Pool, func(tx pgx.Tx) error {
		var err error
		loaded, err = loadInto(ctx, tx, month, f, size, seg)
		return err
	})
	if err != nil {
		return 0, err //nolint:wrapcheck // Says what failed.
	}
	return loaded, nil
}

// loadInto replaces the month's table with the file's rows, using tx, and
// checks them against the segment.
func loadInto(ctx context.Context, tx pgx.Tx, month time.Time, f *os.File, size int64, seg query.LedgerArchiveSegment) (int64, error) {
	table := Table(month)
	if _, err := tx.Exec(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
		return 0, fmt.Errorf("drop old copy: %w", err)
	}
	if _, err := tx.Exec(ctx, "CREATE TABLE "+table+" (LIKE ledger.usage_events INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING INDEXES)"); err != nil {
		return 0, fmt.Errorf("create %s: %w", table, err)
	}
	c := copier{ctx: ctx, tx: tx, table: pgx.Identifier{"ledger", "rehydrated_" + month.Format("2006_01")}}
	got, err := readFile(f, size, c.add)
	if err == nil {
		err = c.flush(ctx)
	}
	if err != nil {
		return 0, fmt.Errorf("load %s: %w", table, err)
	}
	if got.rows != seg.Rows || hex.EncodeToString(got.ids) != seg.IdsSha256 {
		return 0, fmt.Errorf("%s holds %d events, the sweep recorded %d, or not the same ones", seg.Key, got.rows, seg.Rows)
	}
	var loaded int64
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&loaded); err != nil {
		return 0, fmt.Errorf("count %s: %w", table, err)
	}
	if loaded != seg.Rows {
		return 0, fmt.Errorf("%s has %d rows after loading, not %d", table, loaded, seg.Rows)
	}
	return loaded, nil
}

// copier sends rows to a table in batches.
type copier struct {
	tx    pgx.Tx
	table pgx.Identifier
	batch [][]any
	ctx   context.Context //nolint:containedctx // readFile's callback takes no context.
}

func (c *copier) add(r Row) error {
	v, err := values(r)
	if err != nil {
		return err
	}
	c.batch = append(c.batch, v)
	if len(c.batch) == copyBatch {
		return c.flush(c.ctx)
	}
	return nil
}

func (c *copier) flush(ctx context.Context) error {
	if len(c.batch) == 0 {
		return nil
	}
	if _, err := c.tx.CopyFrom(ctx, c.table, archiveColumns, pgx.CopyFromRows(c.batch)); err != nil {
		return fmt.Errorf("copy: %w", err)
	}
	c.batch = c.batch[:0]
	return nil
}

var archiveColumns = []string{
	"id", "at", "received_at", "edge_id", "identity", "project_id", "build_id", "ecosystem", "kind", "purl", "version", "version_id",
	"filename", "status", "cache", "bytes", "duration_ms", "source_ip", "user_agent", "request_id",
}

// values is a row as usage_events columns.
func values(r Row) ([]any, error) {
	uid := func(s *string) (pgtype.UUID, error) {
		if s == nil {
			return pgtype.UUID{}, nil
		}
		u, err := ulid.ParseStrict(*s)
		if err != nil {
			return pgtype.UUID{}, fmt.Errorf("event %s: ID %q: %w", r.ID, *s, err)
		}
		return pgtype.UUID{Bytes: u, Valid: true}, nil
	}
	ids := make([]pgtype.UUID, 4)
	for i, s := range []*string{&r.ID, &r.EdgeID, r.ProjectID, r.BuildID} {
		u, err := uid(s)
		if err != nil {
			return nil, err
		}
		ids[i] = u
	}
	var ip *netip.Addr
	if r.SourceIP != nil {
		addr, err := netip.ParseAddr(*r.SourceIP)
		if err != nil {
			return nil, fmt.Errorf("event %s: source IP %q: %w", r.ID, *r.SourceIP, err)
		}
		ip = &addr
	}
	return []any{
		ids[0], r.At, r.ReceivedAt, ids[1], r.Identity, ids[2], ids[3], r.Ecosystem, r.Kind, r.Purl, r.Version, r.VersionID,
		r.Filename, r.Status, r.Cache, r.Bytes, r.DurationMS, ip, r.UserAgent, r.RequestID,
	}, nil
}

// expire drops rehydrated months past their time. The archive keeps
// their events.
func (a *Archiver) expire(ctx context.Context) error {
	now := a.opts.Clock.Now().UTC()
	months, err := query.New(a.opts.Pool).ExpiredRehydrations(ctx, ts(now))
	if err != nil {
		return fmt.Errorf("list expired rehydrations: %w", err)
	}
	for _, m := range months {
		err := pgx.BeginFunc(ctx, a.opts.Pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "DROP TABLE IF EXISTS "+Table(m.Time)); err != nil {
				return fmt.Errorf("drop %s: %w", Table(m.Time), err)
			}
			if err := query.New(tx).DeleteRehydration(ctx, m); err != nil {
				return fmt.Errorf("forget rehydration: %w", err)
			}
			return audit.Write(ctx, tx, audit.Entry{
				ID: a.opts.IDs.New(), At: now, Actor: "system", Action: "ledger.rehydrate.expire", Target: "ledger:" + m.Time.Format("2006-01"),
			})
		})
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
	}
	return nil
}
