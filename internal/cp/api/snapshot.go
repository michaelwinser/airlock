package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	gen "github.com/michaelwinser/airlock/api"
)

// GetSnapshot implements gen.StrictServerInterface.
func (s *server) GetSnapshot(ctx context.Context, req gen.GetSnapshotRequestObject) (gen.GetSnapshotResponseObject, error) {
	signed, err := s.policy.Snapshot(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	etag := `"` + strconv.FormatInt(signed.Revision, 10) + `"`
	if req.Params.IfNoneMatch != nil && matches(*req.Params.IfNoneMatch, etag) {
		return snapshotResponse{etag: etag}, nil
	}
	return snapshotResponse{etag: etag, envelope: signed.Envelope}, nil
}

// matches reports whether an If-None-Match value names etag (RFC 9110
// §13.1.2: a list, weak comparison).
func matches(header, etag string) bool {
	for v := range strings.SplitSeq(header, ",") {
		v = strings.TrimPrefix(strings.TrimSpace(v), "W/")
		if v == etag || v == "*" {
			return true
		}
	}
	return false
}

// snapshotResponse writes the envelope's bytes as stored: re-encoding
// them would break the signature. No envelope means 304.
type snapshotResponse struct {
	etag     string
	envelope []byte
}

func (r snapshotResponse) VisitGetSnapshotResponse(w http.ResponseWriter) error {
	w.Header().Set("ETag", r.etag)
	if r.envelope == nil {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(r.envelope)
	return err //nolint:wrapcheck // The client went away; nothing to add.
}
