package builds

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
	"github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// Paths the edge answers itself (ADR-0016, ARCH-SEC-3).
const (
	Prefix       = "/airlock/v1/"
	PathMetadata = Prefix + "build"
	PathDeclared = Prefix + "build/declared"
)

// Event types.
const (
	TypeMetadata = "build.metadata"
	TypeDeclared = "build.declared"
)

// PartSize is the most components in one build.declared event.
const PartSize = 500

const (
	maxMetadataBytes = 64 << 10
	maxField         = 2048
)

// Options configure a Handler. All are required.
type Options struct {
	// Ship queues an event for the control plane; it must not block.
	Ship    func(gen.UsageEvent)
	Clock   clock.Clock
	IDs     id.Generator
	Log     *slog.Logger
	Metrics prometheus.Registerer
}

// Handler answers the build endpoints.
type Handler struct {
	opts    Options
	uploads *prometheus.CounterVec
}

// New returns a Handler.
func New(opts Options) *Handler {
	h := &Handler{opts: opts, uploads: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "airlock_edge_build_uploads_total",
		Help: "Build metadata and declared files CI jobs sent, by kind (metadata, declared) and result (accepted, refused).",
	}, []string{"kind", "result"})}
	for _, k := range []string{"metadata", "declared"} {
		for _, r := range []string{"accepted", "refused"} {
			h.uploads.WithLabelValues(k, r)
		}
	}
	if opts.Metrics != nil {
		opts.Metrics.MustRegister(h.uploads)
	}
	return h
}

// Metadata is the body of PUT /airlock/v1/build. Fields left out keep
// what an earlier call set.
type Metadata struct {
	Commit      string     `json:"commit,omitempty"`
	Branch      string     `json:"branch,omitempty"`
	PipelineURL string     `json:"pipeline_url,omitempty"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
}

// DeclaredResult is the answer to PUT /airlock/v1/build/declared.
type DeclaredResult struct {
	Identity   string `json:"identity"`
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
	Ecosystem  string `json:"ecosystem"`
	Components int    `json:"components"`
	Skipped    int    `json:"skipped"`
	Parts      int    `json:"parts"`
}

// ServeBuild answers a build endpoint for who, which names a build.
func (h *Handler) ServeBuild(w http.ResponseWriter, r *http.Request, who identity.Identity, requestID string) {
	kind := "metadata"
	if r.URL.Path == PathDeclared {
		kind = "declared"
	}
	status, body := h.serve(r, who, kind)
	result := "accepted"
	if status >= 300 {
		result = "refused"
		h.opts.Log.InfoContext(r.Context(), "build upload refused", obs.KeyRequestID, requestID, "status", status, "reason", body)
		body = map[string]string{"error": fmt.Sprintf("airlock: %s (request %s)", body, requestID)}
	}
	if r.URL.Path == PathMetadata || r.URL.Path == PathDeclared {
		h.uploads.WithLabelValues(kind, result).Inc()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPut)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body) // The client went away; nothing to do.
}

func (h *Handler) serve(r *http.Request, who identity.Identity, kind string) (int, any) {
	switch {
	case r.URL.Path != PathMetadata && r.URL.Path != PathDeclared:
		return http.StatusNotFound, "no such build endpoint; airlockctl ci begin and ci end call them (docs/ci.md)"
	case r.Method != http.MethodPut:
		return http.StatusMethodNotAllowed, "build endpoints take PUT, not " + r.Method
	case kind == "metadata":
		return h.metadata(r, who)
	}
	return h.declared(r, who)
}

func (h *Handler) metadata(r *http.Request, who identity.Identity) (int, any) {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxMetadataBytes))
	dec.DisallowUnknownFields()
	var m Metadata
	if err := dec.Decode(&m); err != nil {
		return http.StatusBadRequest, "the body is not build metadata: " + err.Error()
	}
	if msg := checkMetadata(m); msg != "" {
		return http.StatusBadRequest, msg
	}
	e := h.event(TypeMetadata, who, 0)
	e.Commit, e.Branch, e.PipelineUrl = opt(m.Commit), opt(m.Branch), opt(m.PipelineURL)
	e.StartedAt, e.FinishedAt = utc(m.StartedAt), utc(m.FinishedAt)
	h.opts.Ship(e)
	return http.StatusAccepted, map[string]string{"identity": who.String()}
}

func checkMetadata(m Metadata) string {
	for name, v := range map[string]string{"commit": m.Commit, "branch": m.Branch, "pipeline_url": m.PipelineURL} {
		if len(v) > maxField {
			return fmt.Sprintf("%s is longer than %d bytes", name, maxField)
		}
	}
	if m.PipelineURL != "" {
		u, err := url.Parse(m.PipelineURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return "pipeline_url must be an http or https URL without credentials"
		}
	}
	if m.StartedAt != nil && m.FinishedAt != nil && m.FinishedAt.Before(*m.StartedAt) {
		return "finished_at is before started_at"
	}
	return ""
}

func (h *Handler) declared(r *http.Request, who identity.Identity) (int, any) {
	file := r.URL.Query().Get("file")
	if file == "" || len(file) > maxFileName || strings.ContainsAny(file, "/\\") {
		return http.StatusBadRequest, "name the file with ?file=, such as ?file=package-lock.json (no directory)"
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, MaxFileBytes))
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		return http.StatusRequestEntityTooLarge, fmt.Sprintf("%s is larger than %d MiB, the most Airlock reads", file, MaxFileBytes>>20)
	case err != nil:
		return http.StatusBadRequest, "read the file: " + err.Error()
	}
	d, err := Parse(file, body)
	if err != nil {
		return http.StatusBadRequest, err.Error()
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	parts := max((len(d.Components)+PartSize-1)/PartSize, 1) // An empty file is one empty part.
	for p := range parts {
		chunk := d.Components[min(p*PartSize, len(d.Components)):min((p+1)*PartSize, len(d.Components))]
		e := h.event(TypeDeclared, who, int64(len(body)))
		e.Ecosystem, e.File, e.FileSha256 = d.Ecosystem, &file, &digest
		part, n := p+1, parts
		e.Part, e.Parts = &part, &n
		cs := make([]gen.DeclaredComponent, len(chunk))
		for i, c := range chunk {
			cs[i] = gen.DeclaredComponent{Purl: c.PURL, Version: c.Version, Scope: opt(c.Scope)}
		}
		e.Components = &cs
		h.opts.Ship(e)
	}
	return http.StatusAccepted, DeclaredResult{
		Identity: who.String(), File: file, SHA256: digest, Ecosystem: d.Ecosystem,
		Components: len(d.Components), Skipped: d.Skipped, Parts: parts,
	}
}

// event is a build event with the fields every event needs, neutral
// where they mean nothing for a build (ADR-0016).
func (h *Handler) event(typ string, who identity.Identity, size int64) gen.UsageEvent {
	ident := who.String()
	return gen.UsageEvent{
		Id: h.opts.IDs.New(), Type: typ, At: h.opts.Clock.Now().UTC(), Identity: &ident,
		Ecosystem: "airlock", Kind: "other", Status: http.StatusOK, Cache: "unknown", Bytes: size,
	}
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
