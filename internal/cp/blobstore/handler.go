package blobstore

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// Handler serves GET DownloadPrefix+token: the file a link names, while
// the link is valid. It needs no other credential.
func (s *Store) Handler(log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "airlock: download links are read with GET", http.StatusMethodNotAllowed)
			return
		}
		key, err := s.verify(strings.TrimPrefix(r.URL.Path, DownloadPrefix))
		if err != nil {
			http.Error(w, "airlock: this download link is not valid or has expired; ask for a new one (airlockctl export show <id>)", http.StatusForbidden)
			return
		}
		body, info, err := s.Get(r.Context(), key)
		if errors.Is(err, ErrNotFound) {
			http.Error(w, "airlock: the file this link names no longer exists", http.StatusNotFound)
			return
		}
		if err != nil {
			log.ErrorContext(r.Context(), "download failed", "key", key, obs.KeyErr, err)
			http.Error(w, "airlock: the file could not be read; try again shortly", http.StatusBadGateway)
			return
		}
		defer func() { _ = body.Close() }() // Read-only.
		h := w.Header()
		ct := info.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		h.Set("Content-Type", ct)
		h.Set("Content-Length", strconv.FormatInt(info.Size, 10))
		h.Set("Content-Disposition", `attachment; filename="`+path.Base(key)+`"`)
		h.Set("Cache-Control", "private, no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.Copy(w, body) // The client went away; nothing to do.
	})
}
