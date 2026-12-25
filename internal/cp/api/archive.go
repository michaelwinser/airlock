package api

import (
	"context"
	"errors"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
)

var errNoArchive = errors.New("the ledger archive needs storage: set storage.url (docs/archive.md)")

// GetLedgerArchive implements gen.StrictServerInterface.
func (s *server) GetLedgerArchive(ctx context.Context, _ gen.GetLedgerArchiveRequestObject) (gen.GetLedgerArchiveResponseObject, error) {
	out := gen.GetLedgerArchive200JSONResponse{Retention: s.retention, Months: []gen.ArchiveSegment{}}
	if s.archive == nil {
		return out, nil
	}
	segs, err := s.archive.Segments(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	for _, seg := range segs {
		out.Months = append(out.Months, segmentOut(seg))
	}
	return out, nil
}

// RehydrateMonth implements gen.StrictServerInterface.
func (s *server) RehydrateMonth(ctx context.Context, req gen.RehydrateMonthRequestObject) (gen.RehydrateMonthResponseObject, error) {
	if s.archive == nil {
		return nil, &badRequest{errNoArchive}
	}
	month, err := time.Parse("2006-01", req.Month)
	if err != nil {
		return nil, &badRequest{errors.New("month: want YYYY-MM, such as 2026-09")}
	}
	days := 7
	if req.Body != nil && req.Body.TtlDays != nil {
		days = *req.Body.TtlDays
	}
	if days < 1 || days > 30 {
		return nil, &badRequest{errors.New("ttl_days: 1 to 30")}
	}
	seg, err := s.archive.Rehydrate(ctx, actor(ctx), month, time.Duration(days)*24*time.Hour)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.RehydrateMonth202JSONResponse(segmentOut(seg)), nil
}

func segmentOut(seg ledger.Segment) gen.ArchiveSegment {
	out := gen.ArchiveSegment{
		Month: seg.Period.Format("2006-01"), Rows: seg.Rows, Bytes: seg.Bytes, Sha256: seg.SHA256, ArchivedAt: seg.ArchivedAt,
	}
	if r := seg.Rehydrated; r != nil {
		out.Rehydrated = &gen.Rehydration{
			State: gen.RehydrationState(r.State), Table: r.Table, Error: optString(r.Error), RequestedBy: r.By,
			RequestedAt: r.RequestedAt, ReadyAt: optionalTime(r.ReadyAt), ExpiresAt: r.ExpiresAt,
		}
		if r.State == ledger.RehydrateReady {
			out.Rehydrated.Rows = &r.Rows
		}
	}
	return out
}
