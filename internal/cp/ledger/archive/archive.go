// Package archive is the ledger's archive sweep (DESIGN §9.1, FR-3.6,
// M9a). Each month of raw usage events wholly older than ledger.hot is
// written to storage as Parquet (docs/archive.md), read back and checked
// against the database (row count, and a hash of the event IDs in
// order), recorded in ledger.archive_segments and its partition dropped,
// the last two in one transaction. Nothing is dropped unless its archive
// verifies: the sweep is the only path by which raw events leave
// PostgreSQL (ARCH-DATA-9).
//
// The sweep is idempotent: a month is archived again from the start if
// any step fails, overwriting its file, and a recorded month is never
// touched. Ingest refuses events older than ledger.hot, so a swept month
// receives no more events.
package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/blobstore"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/ledger/store/query"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

// Kinds of job.
const (
	Kind          = "ledger.archive"   // the sweep
	KindRehydrate = "ledger.rehydrate" // loading a month back
)

// Every is how often the sweep runs.
const Every = 6 * time.Hour

// page is how many events are read at a time.
const page = 10_000

// Options configure an Archiver.
type Options struct {
	Pool  *pgxpool.Pool
	Blobs *blobstore.Store
	Clock clock.Clock
	IDs   id.Generator
	Log   *slog.Logger
	Queue *jobs.Queue
	// Hot is ledger.hot: months wholly older than this are archived.
	Hot time.Duration
	// TempDir holds a file while it is verified; "" is the system's.
	TempDir string
}

// Archiver runs the sweep.
type Archiver struct{ opts Options }

// New returns an Archiver.
func New(opts Options) *Archiver { return &Archiver{opts: opts} }

// Kinds are the sweep, scheduled, and rehydrating a month.
func (a *Archiver) Kinds() []jobs.Kind {
	return []jobs.Kind{
		{Name: Kind, Timeout: 30 * time.Minute, MaxAttempts: 3, Backoff: 5 * time.Minute, Every: Every, Handle: func(ctx context.Context, _ jobs.Job) error {
			if err := a.expire(ctx); err != nil {
				return err
			}
			_, err := a.Sweep(ctx)
			return err
		}},
		{Name: KindRehydrate, Timeout: 30 * time.Minute, MaxAttempts: rehydrateAttempts, Backoff: time.Minute, Handle: a.load},
	}
}

var partitionName = regexp.MustCompile(`^usage_events_(\d{4})_(\d{2})$`)

var _ ledger.Archive = (*Archiver)(nil)

// Sweep archives every month due, oldest first, and returns what it
// archived. It stops at the first month that fails.
func (a *Archiver) Sweep(ctx context.Context) ([]ledger.Segment, error) {
	if a.opts.Hot <= 0 {
		return nil, nil
	}
	names, err := query.New(a.opts.Pool).EventPartitions(ctx)
	if err != nil {
		return nil, fmt.Errorf("list ledger partitions: %w", err)
	}
	cutoff := a.opts.Clock.Now().UTC().Add(-a.opts.Hot)
	var out []ledger.Segment
	for _, name := range names {
		m := partitionName.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		month, err := time.Parse("2006-01", m[1]+"-"+m[2])
		if err != nil || month.AddDate(0, 1, 0).After(cutoff) {
			continue
		}
		seg, err := a.archive(ctx, month, name)
		if err != nil {
			return out, fmt.Errorf("archive %s: %w", month.Format("2006-01"), err)
		}
		a.opts.Log.InfoContext(ctx, "ledger month archived", "month", month.Format("2006-01"), "rows", seg.Rows, "bytes", seg.Bytes, "key", seg.Key)
		out = append(out, seg)
	}
	return out, nil
}

// Key is where a month's archive file is kept: a Hive-style layout, so
// external query engines can read the archive as one table.
func Key(month time.Time) string {
	m := month.Format("2006-01")
	return "ledger/usage_events/month=" + m + "/usage_events-" + m + ".parquet"
}

func (a *Archiver) archive(ctx context.Context, month time.Time, partition string) (ledger.Segment, error) {
	// The partition's name matched partitionName, so it is safe in SQL.
	q := query.New(a.opts.Pool)
	if _, err := q.ArchiveSegment(ctx, date(month)); err == nil {
		return ledger.Segment{}, errors.New("the month is recorded as archived but its partition exists: refusing to touch it; investigate before dropping " + partition)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return ledger.Segment{}, fmt.Errorf("read segment: %w", err)
	}
	seg := ledger.Segment{Period: month, Key: Key(month)}
	wrote, err := a.write(ctx, month, &seg)
	if err != nil {
		return ledger.Segment{}, err
	}
	if err := a.verify(ctx, seg, wrote); err != nil {
		return ledger.Segment{}, err
	}
	seg.ArchivedAt = a.opts.Clock.Now().UTC()
	err = pgx.BeginFunc(ctx, a.opts.Pool, func(tx pgx.Tx) error {
		tq := query.New(tx)
		// Count again inside the transaction, holding the partition: what
		// is dropped is exactly what was verified.
		if _, err := tx.Exec(ctx, "LOCK TABLE ledger."+partition+" IN ACCESS EXCLUSIVE MODE"); err != nil {
			return fmt.Errorf("lock partition: %w", err)
		}
		n, err := tq.CountMonth(ctx, query.CountMonthParams{MonthStart: ts(month), MonthEnd: ts(month.AddDate(0, 1, 0))})
		if err != nil {
			return fmt.Errorf("count: %w", err)
		}
		if n != seg.Rows {
			return fmt.Errorf("the month has %d events, the archive %d: not dropping it", n, seg.Rows)
		}
		if err := tq.InsertArchiveSegment(ctx, query.InsertArchiveSegmentParams{
			Period: date(month), Key: seg.Key, Rows: seg.Rows, Bytes: seg.Bytes, Sha256: seg.SHA256,
			IdsSha256: hex.EncodeToString(wrote.ids), ArchivedAt: ts(seg.ArchivedAt),
		}); err != nil {
			return fmt.Errorf("record segment: %w", err)
		}
		if err := audit.Write(ctx, tx, audit.Entry{
			ID: a.opts.IDs.New(), At: seg.ArchivedAt, Actor: "system", Action: "ledger.archive",
			Target: "ledger:" + month.Format("2006-01"), After: seg,
		}); err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		if _, err := tx.Exec(ctx, "DROP TABLE ledger."+partition); err != nil {
			return fmt.Errorf("drop partition: %w", err)
		}
		return nil
	})
	if err != nil {
		return ledger.Segment{}, err //nolint:wrapcheck // Says what failed.
	}
	return seg, nil
}

// write streams the month's events into storage.
func (a *Archiver) write(ctx context.Context, month time.Time, seg *ledger.Segment) (summary, error) {
	pr, pw := io.Pipe()
	file := sha256.New()
	w := newWriter(io.MultiWriter(pw, file))
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		err := a.events(gctx, month, w)
		if err == nil {
			err = w.close()
		}
		_ = pw.CloseWithError(err) // Always nil.
		return err
	})
	g.Go(func() error {
		n, err := a.opts.Blobs.Put(gctx, seg.Key, "application/vnd.apache.parquet", pr)
		seg.Bytes = n
		_ = pr.CloseWithError(err) // Always nil; stops the writer if Put failed.
		return err                 //nolint:wrapcheck // Says what failed.
	})
	if err := g.Wait(); err != nil {
		return summary{}, err //nolint:wrapcheck // Says what failed.
	}
	seg.Rows, seg.SHA256 = w.rows, hex.EncodeToString(file.Sum(nil))
	return summary{rows: w.rows, ids: w.ids.Sum(nil)}, nil
}

func (a *Archiver) events(ctx context.Context, month time.Time, w *writer) error {
	q := query.New(a.opts.Pool)
	p := query.ArchivePageParams{MonthStart: ts(month), MonthEnd: ts(month.AddDate(0, 1, 0)), AfterID: pgtype.UUID{Valid: true}, Lim: page}
	for {
		rows, err := q.ArchivePage(ctx, p)
		if err != nil {
			return fmt.Errorf("read events: %w", err)
		}
		if len(rows) > 0 {
			if err := w.write(rows); err != nil {
				return err
			}
			p.AfterID = rows[len(rows)-1].ID
		}
		if len(rows) < page {
			return nil
		}
	}
}

// verify reads the stored file back, through storage, and checks it is
// the file written and holds the events read.
func (a *Archiver) verify(ctx context.Context, seg ledger.Segment, wrote summary) error {
	f, size, sum, err := a.fetch(ctx, seg.Key)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	if size != seg.Bytes || sum != seg.SHA256 {
		return fmt.Errorf("verify %s: storage holds %d bytes with SHA-256 %s, not the %d bytes written (%s)", seg.Key, size, sum, seg.Bytes, seg.SHA256)
	}
	got, err := readFile(f, size, nil)
	if err != nil {
		return fmt.Errorf("verify %s: %w", seg.Key, err)
	}
	if got.rows != wrote.rows || !bytes.Equal(got.ids, wrote.ids) {
		return fmt.Errorf("verify %s: the file holds %d events, not the %d read, or not the same ones", seg.Key, got.rows, wrote.rows)
	}
	return nil
}

// fetch copies a stored file to a temporary file, returning it open with
// its size and SHA-256.
func (a *Archiver) fetch(ctx context.Context, key string) (*os.File, int64, string, error) {
	r, _, err := a.opts.Blobs.Get(ctx, key)
	if err != nil {
		return nil, 0, "", err //nolint:wrapcheck // Says what failed.
	}
	defer func() { _ = r.Close() }()
	f, err := os.CreateTemp(a.opts.TempDir, "airlock-archive-*.parquet")
	if err != nil {
		return nil, 0, "", fmt.Errorf("temporary file: %w", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, 0, "", fmt.Errorf("read %s back: %w", key, err)
	}
	return f, n, hex.EncodeToString(h.Sum(nil)), nil
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func date(t time.Time) pgtype.Date { return pgtype.Date{Time: t, Valid: true} }
