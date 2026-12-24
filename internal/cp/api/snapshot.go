package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// GetSnapshot implements gen.StrictServerInterface.
func (s *server) GetSnapshot(ctx context.Context, req gen.GetSnapshotRequestObject) (gen.GetSnapshotResponseObject, error) {
	schema := ""
	if req.Params.Schema != nil {
		schema = *req.Params.Schema
	}
	signed, err := s.policy.Snapshot(ctx, schema)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	// The forms of one revision differ, so their ETags must. v1 keeps the
	// bare revision it had before M4: edges from then build If-None-Match
	// from the revision, not from the ETag.
	tag := strconv.FormatInt(signed.Revision, 10)
	if signed.Schema == snapshot.SchemaV2 {
		tag += "-v2"
	}
	etag := `"` + tag + `"`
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

// GetSnapshotPart implements gen.StrictServerInterface.
func (s *server) GetSnapshotPart(ctx context.Context, req gen.GetSnapshotPartRequestObject) (gen.GetSnapshotPartResponseObject, error) {
	gz, err := s.policy.Part(ctx, req.Digest)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return partResponse(gz), nil
}

// partResponse sends a part as stored: gzip-compressed JSON. Parts are
// addressed by digest, so they never change and may be cached.
type partResponse []byte

func (r partResponse) VisitGetSnapshotPartResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(r)
	return err //nolint:wrapcheck // The client went away; nothing to add.
}
