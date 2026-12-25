package web

import (
	"context"
	"net/http"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

type overviewData struct {
	Status                            *gen.Status
	Pending, Blocked, Exposure, Usage *gen.Report
	Today                             string
}

func (u *UI) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, err := u.api.GetStatusWithResponse(ctx)
	if err == nil {
		err = check(st.StatusCode(), st.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	now := u.clock.Now().UTC()
	today := now.Format(time.DateOnly)
	week := now.AddDate(0, 0, -6).Format(time.DateOnly)
	d := overviewData{Status: st.JSON200, Today: today}
	for _, q := range []struct {
		name  string
		since *string
		into  **gen.Report
	}{
		{"pending-age", nil, &d.Pending},
		{"blocked-fetches", &today, &d.Blocked},
		{"exposure", &week, &d.Exposure},
		{"usage-by-ecosystem", &today, &d.Usage},
	} {
		rep, err := u.report(ctx, q.name, gen.GetReportParams{Since: q.since})
		if err != nil {
			u.fail(w, r, err)
			return
		}
		*q.into = rep
	}
	u.pages.render(w, r, http.StatusOK, "overview", page{Title: "Overview", Nav: "overview", Data: d})
}

// report runs a report from the catalog.
func (u *UI) report(ctx context.Context, name string, p gen.GetReportParams) (*gen.Report, error) {
	resp, err := u.api.GetReportWithResponse(ctx, name, &p)
	if err != nil {
		return nil, err //nolint:wrapcheck // In-process; shown by fail.
	}
	if err := check(resp.StatusCode(), resp.Body, http.StatusOK); err != nil {
		return nil, err
	}
	return resp.JSON200, nil
}
