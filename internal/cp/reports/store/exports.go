package store

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/sync/errgroup"

	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/cp/reports"
	"github.com/michaelwinser/airlock/internal/cp/reports/store/query"
)

// page is how many rows a dataset reads at a time.
const page = 5000

// maxAttempts is the export job's MaxAttempts: after the last, the export
// is marked failed.
const maxAttempts = 3

// Content types of the formats.
var contentTypes = map[string]string{reports.FormatCSV: "text/csv; charset=utf-8", reports.FormatJSONL: "application/x-ndjson"}

// runExport writes an export's dataset to storage. It is idempotent: a
// rerun writes the same key again and records the files once more.
func (s *Store) runExport(ctx context.Context, j jobs.Job) error {
	var p exportPayload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return fmt.Errorf("%s payload: %w", reports.KindExport, err)
	}
	uid, err := postgres.UUID(p.ID)
	if err != nil {
		return err //nolint:wrapcheck // Says what is wrong.
	}
	q := query.New(s.opts.Pool)
	row, err := q.GetExport(ctx, uid)
	if err != nil {
		return fmt.Errorf("read export %s: %w", p.ID, err)
	}
	if row.State == reports.StateDone || row.State == reports.StateFailed {
		return nil
	}
	if s.opts.Blobs == nil {
		return s.fail(ctx, uid, reports.ErrNoStorage.Error())
	}
	if err := q.StartExport(ctx, uid); err != nil {
		return fmt.Errorf("start export %s: %w", p.ID, err)
	}
	f, err := s.write(ctx, p.ID, row)
	if err != nil {
		if j.Attempt >= maxAttempts {
			return s.fail(ctx, uid, err.Error())
		}
		return err
	}
	files, err := json.Marshal([]reports.File{f})
	if err != nil {
		return fmt.Errorf("export %s files: %w", p.ID, err)
	}
	if err := q.FinishExport(ctx, query.FinishExportParams{ID: uid, Files: files, FinishedAt: ts(s.opts.Clock.Now().UTC())}); err != nil {
		return fmt.Errorf("finish export %s: %w", p.ID, err)
	}
	return nil
}

func (s *Store) fail(ctx context.Context, uid pgtype.UUID, reason string) error {
	if err := query.New(s.opts.Pool).FailExport(ctx, query.FailExportParams{ID: uid, Error: reason, FinishedAt: ts(s.opts.Clock.Now().UTC())}); err != nil {
		return fmt.Errorf("record a failed export: %w", err)
	}
	return nil
}

// write streams the dataset into storage, counting rows and hashing it on
// the way.
func (s *Store) write(ctx context.Context, exportID string, row query.ReportsExport) (reports.File, error) {
	name := row.Dataset + "." + row.Format
	f := reports.File{Name: name, Key: "exports/" + exportID + "/" + name}
	pr, pw := io.Pipe()
	h := sha256.New()
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		w := newRowWriter(row.Format, io.MultiWriter(pw, h))
		n, err := s.dataset(gctx, row, w)
		if err == nil {
			err = w.flush()
		}
		f.Rows = n
		_ = pw.CloseWithError(err) // Always nil.
		return err
	})
	g.Go(func() error {
		n, err := s.opts.Blobs.Put(gctx, f.Key, contentTypes[row.Format], pr)
		f.Bytes = n
		_ = pr.CloseWithError(err) // Always nil; stops the writer if Put failed.
		return err                 //nolint:wrapcheck // Says what failed.
	})
	if err := g.Wait(); err != nil {
		return reports.File{}, fmt.Errorf("export %s: %w", exportID, err)
	}
	f.SHA256 = hex.EncodeToString(h.Sum(nil))
	return f, nil
}

// dataset writes the export's rows and returns how many.
func (s *Store) dataset(ctx context.Context, e query.ReportsExport, w rowWriter) (int64, error) {
	switch e.Dataset {
	case reports.DatasetUsage:
		return s.usage(ctx, e.ProjectID, w)
	case reports.DatasetEvents:
		return s.events(ctx, e, w)
	case reports.DatasetDecisions:
		return s.decisions(ctx, e.ProjectID, w)
	case reports.DatasetFindings:
		return s.findings(ctx, e.ProjectID, w)
	}
	return 0, fmt.Errorf("unknown dataset %q", e.Dataset)
}

var usageColumns = []string{"project", "purl", "ecosystem", "version", "first_seen", "last_seen", "build_count", "last_build"}

func (s *Store) usage(ctx context.Context, project pgtype.UUID, w rowWriter) (int64, error) {
	if err := w.header(usageColumns); err != nil {
		return 0, err
	}
	q := query.New(s.opts.Pool)
	var (
		n     int64
		after = query.UsagePageParams{ProjectID: project, AfterProject: pgtype.UUID{Valid: true}, Lim: page}
	)
	for {
		rows, err := q.UsagePage(ctx, after)
		if err != nil {
			return n, fmt.Errorf("read usage: %w", err)
		}
		for _, r := range rows {
			if err := w.row([]any{r.Project, r.Purl, r.Ecosystem, r.Version, r.FirstSeen.Time, r.LastSeen.Time, r.BuildCount, r.LastBuild.String}); err != nil {
				return n, err
			}
			n++
		}
		if len(rows) < page {
			return n, nil
		}
		last := rows[len(rows)-1]
		after.AfterProject, after.AfterVersion = last.ProjectID, last.VersionID
	}
}

var eventColumns = []string{
	"id", "at", "project", "build", "identity", "ecosystem", "kind", "purl", "version", "filename",
	"status", "cache", "bytes", "duration_ms", "request_id",
}

// Bounds of an unbounded events export.
var (
	beginning = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	end       = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
)

func (s *Store) events(ctx context.Context, e query.ReportsExport, w rowWriter) (int64, error) {
	if err := w.header(eventColumns); err != nil {
		return 0, err
	}
	since, until := ts(beginning), ts(end)
	if e.Since.Valid {
		since = e.Since
	}
	if e.Until.Valid {
		until = e.Until
	}
	q := query.New(s.opts.Pool)
	var (
		n     int64
		after = query.EventsPageParams{Since: since, Until: until, ProjectID: e.ProjectID, AfterID: pgtype.UUID{Valid: true}, AfterAt: ts(beginning), Lim: page}
	)
	for {
		rows, err := q.EventsPage(ctx, after)
		if err != nil {
			return n, fmt.Errorf("read events: %w", err)
		}
		for _, r := range rows {
			if err := w.row([]any{
				"evt_" + postgres.ULID(r.ID), r.At.Time, r.Project.String, r.Build.String, r.Identity, r.Ecosystem, r.Kind,
				r.Purl, r.Version, r.Filename, int64(r.Status), r.Cache, r.Bytes, r.DurationMs, r.RequestID,
			}); err != nil {
				return n, err
			}
			n++
		}
		if len(rows) < page {
			return n, nil
		}
		last := rows[len(rows)-1]
		after.AfterID, after.AfterAt = last.ID, last.At
	}
}

var decisionColumns = []string{"decision", "purl", "ecosystem", "version", "state", "monitor_state", "rules", "updated_at"}

func (s *Store) decisions(ctx context.Context, project pgtype.UUID, w rowWriter) (int64, error) {
	if err := w.header(decisionColumns); err != nil {
		return 0, err
	}
	q := query.New(s.opts.Pool)
	var (
		n     int64
		after = query.DecisionsPageParams{ProjectID: project, Lim: page}
	)
	for {
		rows, err := q.DecisionsPage(ctx, after)
		if err != nil {
			return n, fmt.Errorf("read decisions: %w", err)
		}
		for _, r := range rows {
			if err := w.row([]any{"d_" + postgres.ULID(r.ID), r.Purl, r.Ecosystem, r.Version, r.State, r.ShadowState, r.Rules, r.UpdatedAt.Time}); err != nil {
				return n, err
			}
			n++
		}
		if len(rows) < page {
			return n, nil
		}
		after.AfterVersion = rows[len(rows)-1].VersionID
	}
}

var findingColumns = []string{
	"finding", "advisory", "aliases", "severity", "cvss", "purl", "version", "source", "state", "first_seen", "resolved_at", "resolved_reason", "summary",
}

func (s *Store) findings(ctx context.Context, project pgtype.UUID, w rowWriter) (int64, error) {
	if err := w.header(findingColumns); err != nil {
		return 0, err
	}
	q := query.New(s.opts.Pool)
	var (
		n     int64
		after = query.FindingsPageParams{ProjectID: project, AfterID: pgtype.UUID{Valid: true}, Lim: page}
	)
	for {
		rows, err := q.FindingsPage(ctx, after)
		if err != nil {
			return n, fmt.Errorf("read findings: %w", err)
		}
		for _, r := range rows {
			var cvss *float32
			if r.CvssScore.Valid {
				cvss = &r.CvssScore.Float32
			}
			if err := w.row([]any{
				"fnd_" + postgres.ULID(r.ID), r.AdvisoryID, r.Aliases, r.Severity, cvss, r.PackagePurl, r.Version, r.Source, r.State,
				r.FirstSeenAt.Time, r.ResolvedAt.Time, r.ResolvedReason, r.Summary,
			}); err != nil {
				return n, err
			}
			n++
		}
		if len(rows) < page {
			return n, nil
		}
		after.AfterID = rows[len(rows)-1].ID
	}
}

// rowWriter writes a dataset in one format: a header, then rows of
// strings, integers, times (RFC 3339, UTC; zero is empty or null),
// optional numbers (*float32, at their precision) and lists of strings (in CSV, joined with
// ";").
type rowWriter interface {
	header(cols []string) error
	row(vals []any) error
	flush() error
}

func newRowWriter(format string, w io.Writer) rowWriter {
	if format == reports.FormatJSONL {
		return &jsonlWriter{w: w}
	}
	return &csvWriter{w: csv.NewWriter(w)}
}

type csvWriter struct{ w *csv.Writer }

func (c *csvWriter) header(cols []string) error { return c.w.Write(cols) } //nolint:wrapcheck // Pipe errors say what failed.

func (c *csvWriter) row(vals []any) error {
	rec := make([]string, len(vals))
	for i, v := range vals {
		switch x := v.(type) {
		case string:
			rec[i] = x
		case int64:
			rec[i] = strconv.FormatInt(x, 10)
		case time.Time:
			rec[i] = formatTime(x)
		case *float32:
			if x != nil {
				rec[i] = strconv.FormatFloat(float64(*x), 'f', -1, 32)
			}
		case []string:
			rec[i] = strings.Join(x, ";")
		}
	}
	return c.w.Write(rec) //nolint:wrapcheck // Pipe errors say what failed.
}

func (c *csvWriter) flush() error { c.w.Flush(); return c.w.Error() } //nolint:wrapcheck // As above.

type jsonlWriter struct {
	w    io.Writer
	cols []string
	buf  []byte
}

func (j *jsonlWriter) header(cols []string) error { j.cols = cols; return nil }

// row writes one JSON object, its keys in column order.
func (j *jsonlWriter) row(vals []any) error {
	b := append(j.buf[:0], '{')
	for i, v := range vals {
		if i > 0 {
			b = append(b, ',')
		}
		b = strconv.AppendQuote(b, j.cols[i])
		b = append(b, ':')
		switch x := v.(type) {
		case string:
			enc, _ := json.Marshal(x) // A string always encodes.
			b = append(b, enc...)
		case int64:
			b = strconv.AppendInt(b, x, 10)
		case time.Time:
			if x.IsZero() {
				b = append(b, "null"...)
			} else {
				b = strconv.AppendQuote(b, formatTime(x))
			}
		case *float32:
			if x == nil {
				b = append(b, "null"...)
			} else {
				b = strconv.AppendFloat(b, float64(*x), 'f', -1, 32)
			}
		case []string:
			if x == nil {
				x = []string{}
			}
			enc, _ := json.Marshal(x) // A []string always encodes.
			b = append(b, enc...)
		}
	}
	b = append(b, '}', '\n')
	j.buf = b
	_, err := j.w.Write(b)
	return err //nolint:wrapcheck // Pipe errors say what failed.
}

func (j *jsonlWriter) flush() error { return nil }

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
