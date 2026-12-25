// Package store implements the reports module on PostgreSQL and the
// control plane's storage. Datasets are read from published views only
// (query/published_views.sql, ARCH-MOD-4).
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/blobstore"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/cp/reports"
	"github.com/michaelwinser/airlock/internal/cp/reports/store/query"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

// ExportPrefix is the type prefix of export IDs in the API.
const ExportPrefix = "exp_"

// Options configure a Store.
type Options struct {
	Pool  *pgxpool.Pool
	Queue *jobs.Queue
	Clock clock.Clock
	IDs   id.Generator
	// Blobs is the control plane's storage; nil when storage.url is unset.
	Blobs *blobstore.Store
	// LinkTTL is how long download links are valid.
	LinkTTL time.Duration
}

// Store is the reports module.
type Store struct{ opts Options }

var _ reports.Service = (*Store)(nil)

// New returns a Store.
func New(opts Options) *Store { return &Store{opts: opts} }

// Kinds are the module's jobs.
func (s *Store) Kinds() []jobs.Kind {
	return []jobs.Kind{{Name: reports.KindExport, Timeout: 30 * time.Minute, MaxAttempts: maxAttempts, Backoff: time.Minute, Handle: s.runExport}}
}

// exportPayload is a KindExport job's payload.
type exportPayload struct {
	ID string `json:"id"`
}

// CreateExport implements reports.Service.
func (s *Store) CreateExport(ctx context.Context, req reports.ExportRequest) (reports.Export, error) {
	if s.opts.Blobs == nil {
		return reports.Export{}, reports.ErrNoStorage
	}
	if err := validate(&req); err != nil {
		return reports.Export{}, err
	}
	now := s.opts.Clock.Now().UTC()
	ulid := s.opts.IDs.New()
	uid, err := postgres.UUID(ulid)
	if err != nil {
		return reports.Export{}, err //nolint:wrapcheck // Says what is wrong.
	}
	out := reports.Export{
		ID: ExportPrefix + ulid, Dataset: req.Dataset, Format: req.Format, Since: req.Since, Until: req.Until,
		State: reports.StateQueued, By: req.By, CreatedAt: now,
	}
	err = pgx.BeginFunc(ctx, s.opts.Pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		project, err := s.project(ctx, q, req.Project)
		if err != nil {
			return err
		}
		out.Project = project.Path
		if err := q.InsertExport(ctx, query.InsertExportParams{
			ID: uid, Dataset: req.Dataset, Format: req.Format, ProjectID: project.ID, Project: project.Path,
			Since: optTime(req.Since), Until: optTime(req.Until), ByActor: req.By, CreatedAt: ts(now),
		}); err != nil {
			return fmt.Errorf("record export: %w", err)
		}
		if err := s.opts.Queue.Enqueue(ctx, tx, jobs.Spec{Kind: reports.KindExport, Key: ulid, Payload: exportPayload{ID: ulid}}); err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.opts.IDs.New(), At: now, Actor: req.By, Action: "export.create", Target: "export:" + out.ID, After: out,
		})
	})
	if err != nil {
		return reports.Export{}, err //nolint:wrapcheck // Says what failed.
	}
	return out, nil
}

// project resolves a project by path or prj_ ID; the zero project when
// ref is empty.
func (s *Store) project(ctx context.Context, q *query.Queries, ref string) (query.ProjectByPathRow, error) {
	if ref == "" {
		return query.ProjectByPathRow{}, nil
	}
	var (
		p   query.ProjectByPathRow
		err error
	)
	if raw, ok := strings.CutPrefix(ref, "prj_"); ok {
		uid, perr := postgres.UUID(raw)
		if perr != nil {
			return p, &reports.InvalidError{Reason: fmt.Sprintf("project %q is not a project ID", ref)}
		}
		var r query.ProjectByIDRow
		r, err = q.ProjectByID(ctx, uid)
		p = query.ProjectByPathRow(r)
	} else {
		p, err = q.ProjectByPath(ctx, ref)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return p, fmt.Errorf("project %q: %w", ref, reports.ErrNotFound)
	}
	if err != nil {
		return p, fmt.Errorf("read project %q: %w", ref, err)
	}
	return p, nil
}

func validate(req *reports.ExportRequest) error {
	switch req.Dataset {
	case reports.DatasetUsage, reports.DatasetEvents, reports.DatasetDecisions, reports.DatasetFindings:
	default:
		return &reports.InvalidError{Reason: fmt.Sprintf("dataset %q is not usage, events, decisions or findings", req.Dataset)}
	}
	if req.Format == "" {
		req.Format = reports.FormatCSV
	}
	if req.Format != reports.FormatCSV && req.Format != reports.FormatJSONL {
		return &reports.InvalidError{Reason: fmt.Sprintf("format %q is not csv or jsonl", req.Format)}
	}
	if req.Dataset != reports.DatasetEvents && (!req.Since.IsZero() || !req.Until.IsZero()) {
		return &reports.InvalidError{Reason: "since and until apply to the events dataset only"}
	}
	if !req.Since.IsZero() && !req.Until.IsZero() && !req.Since.Before(req.Until) {
		return &reports.InvalidError{Reason: "since is not before until"}
	}
	return nil
}

// Export implements reports.Service.
func (s *Store) Export(ctx context.Context, exportID string) (reports.Export, bool, error) {
	raw, ok := strings.CutPrefix(exportID, ExportPrefix)
	uid, err := postgres.UUID(raw)
	if !ok || err != nil {
		return reports.Export{}, false, nil
	}
	row, err := query.New(s.opts.Pool).GetExport(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return reports.Export{}, false, nil
	}
	if err != nil {
		return reports.Export{}, false, fmt.Errorf("read export %s: %w", exportID, err)
	}
	e, err := exportOf(row)
	return e, err == nil, err
}

// Exports implements reports.Service.
func (s *Store) Exports(ctx context.Context, limit int) ([]reports.Export, error) {
	rows, err := query.New(s.opts.Pool).ListExports(ctx, int32(min(max(limit, 1), 1000)))
	if err != nil {
		return nil, fmt.Errorf("list exports: %w", err)
	}
	out := make([]reports.Export, 0, len(rows))
	for _, r := range rows {
		e, err := exportOf(r)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// Links implements reports.Service.
func (s *Store) Links(ctx context.Context, e reports.Export) ([]reports.Link, error) {
	if s.opts.Blobs == nil {
		return nil, reports.ErrNoStorage
	}
	out := make([]reports.Link, 0, len(e.Files))
	for _, f := range e.Files {
		u, exp, err := s.opts.Blobs.Link(ctx, f.Key, s.opts.LinkTTL)
		if err != nil {
			return nil, err //nolint:wrapcheck // Says what failed.
		}
		out = append(out, reports.Link{File: f, URL: u, Expires: exp})
	}
	return out, nil
}

func exportOf(r query.ReportsExport) (reports.Export, error) {
	e := reports.Export{
		ID: ExportPrefix + postgres.ULID(r.ID), Dataset: r.Dataset, Format: r.Format, Project: r.Project,
		Since: r.Since.Time, Until: r.Until.Time, State: r.State, Error: r.Error, By: r.ByActor,
		CreatedAt: r.CreatedAt.Time, FinishedAt: r.FinishedAt.Time,
	}
	if err := json.Unmarshal(r.Files, &e.Files); err != nil {
		return reports.Export{}, fmt.Errorf("export %s files: %w", e.ID, err)
	}
	return e, nil
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func optTime(t time.Time) pgtype.Timestamptz {
	if t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return ts(t)
}
