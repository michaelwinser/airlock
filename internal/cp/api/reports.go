package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/reports"
)

var errNoReports = errors.New("reports are not available on this control plane")

// ListReports implements gen.StrictServerInterface.
func (s *server) ListReports(_ context.Context, _ gen.ListReportsRequestObject) (gen.ListReportsResponseObject, error) {
	if s.exports == nil {
		return nil, &badRequest{errNoReports}
	}
	out := gen.ListReports200JSONResponse{Items: []gen.ReportInfo{}}
	for _, i := range s.exports.Catalog() {
		params := i.Params
		if params == nil {
			params = []string{}
		}
		out.Items = append(out.Items, gen.ReportInfo{Name: i.Name, Title: i.Title, Description: i.Description, Params: params})
	}
	return out, nil
}

// GetReport implements gen.StrictServerInterface.
func (s *server) GetReport(ctx context.Context, req gen.GetReportRequestObject) (gen.GetReportResponseObject, error) {
	if s.exports == nil {
		return nil, &badRequest{errNoReports}
	}
	p := reports.Params{Project: opt0(req.Params.Project)}
	var err error
	if p.Since, err = reportDay("since", req.Params.Since); err != nil {
		return nil, err
	}
	if p.Until, err = reportDay("until", req.Params.Until); err != nil {
		return nil, err
	}
	r, err := s.exports.Report(ctx, req.Name, p)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetReport200JSONResponse(reportOut(r)), nil
}

func reportDay(name string, v *string) (time.Time, error) {
	if v == nil || *v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.DateOnly, *v)
	if err != nil {
		return time.Time{}, &badRequest{fmt.Errorf("%s %q: want a date such as 2026-12-01", name, *v)}
	}
	return t, nil
}

func reportOut(r reports.Report) gen.Report {
	out := gen.Report{
		Name: r.Name, Title: r.Title, Description: r.Description, GeneratedAt: r.GeneratedAt,
		Project: optString(r.Project), Columns: make([]gen.ReportColumn, len(r.Columns)), Rows: make([][]any, len(r.Rows)),
	}
	if !r.Since.IsZero() {
		out.Since, out.Until = &openapi_types.Date{Time: r.Since}, &openapi_types.Date{Time: r.Until}
	}
	for i, c := range r.Columns {
		out.Columns[i] = gen.ReportColumn{Name: c.Name, Type: gen.ReportColumnType(c.Type), Description: optString(c.Description)}
	}
	for i, row := range r.Rows {
		vals := make([]any, len(row))
		for j, v := range row {
			vals[j] = reportValue(r.Columns[j].Type, v)
		}
		out.Rows[i] = vals
	}
	return out
}

// reportValue renders a value as its column's type says: times as RFC
// 3339 or dates, a zero time as null, a nil list as empty.
func reportValue(typ string, v any) any {
	switch x := v.(type) {
	case time.Time:
		switch {
		case x.IsZero():
			return nil
		case typ == reports.TypeDate:
			return x.UTC().Format(time.DateOnly)
		}
		return x.UTC().Format(time.RFC3339)
	case []string:
		if x == nil {
			return []string{}
		}
	}
	return v
}
