package api

import (
	"context"

	gen "github.com/michaelwinser/airlock/api"
)

const anomalyPrefix = "anm_"

// ListAnomalies implements gen.StrictServerInterface.
func (s *server) ListAnomalies(ctx context.Context, req gen.ListAnomaliesRequestObject) (gen.ListAnomaliesResponseObject, error) {
	projectID := ""
	if req.Params.Project != nil {
		proj, err := s.project(ctx, *req.Params.Project)
		if err != nil {
			return nil, err
		}
		projectID = proj.ID
	}
	p, err := ledgerPage(req.Params.Cursor, req.Params.Limit)
	if err != nil {
		return nil, err
	}
	found, next, err := s.ledger.Anomalies(ctx, projectID, p)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.ListAnomalies200JSONResponse{Items: make([]gen.Anomaly, 0, len(found))}
	for _, a := range found {
		out.Items = append(out.Items, gen.Anomaly{
			Id: anomalyPrefix + a.ID, Kind: gen.AnomalyKind(a.Kind),
			Project: gen.ProjectRefName{Id: projectPrefix + a.ProjectID, Path: a.Project},
			Network: a.Network.String(), SourceIp: a.SourceIP.String(), Identity: a.Identity,
			At: a.At, DetectedAt: a.DetectedAt,
		})
	}
	if next != "" {
		out.NextCursor = &next
	}
	return out, nil
}
