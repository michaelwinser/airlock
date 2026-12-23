package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/michaelwinser/airlock/internal/edge/classify"
)

// Record is one line of the edge request log (ROADMAP M1): who asked for
// what, and what happened. Field names follow CODE-LOG-3.
type Record struct {
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id"`
	Project   string    `json:"project,omitempty"`
	Build     string    `json:"build,omitempty"`
	Anonymous bool      `json:"anonymous,omitempty"`
	Ecosystem string    `json:"ecosystem,omitempty"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	// Kind, PURL, Version and Filename say what was fetched
	// (internal/edge/classify). Kind is empty for paths outside every
	// ecosystem prefix, and the others when the path names no package.
	// PURL has no version; Version carries it.
	Kind       classify.Kind `json:"kind,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Version    string        `json:"version,omitempty"`
	Filename   string        `json:"filename,omitempty"`
	Status     int           `json:"status"`
	Bytes      int64         `json:"bytes"`
	DurationMS float64       `json:"duration_ms"`
	Outcome    Outcome       `json:"outcome"`
	SourceIP   string        `json:"source_ip"`
	UserAgent  string        `json:"user_agent,omitempty"`
}

// maxLoggedPath bounds the path stored per record.
const maxLoggedPath = 2048

// RecordSink receives a Record for every request.
type RecordSink interface {
	Write(Record) error
}

// JSONLog writes Records as JSON lines. It is safe for concurrent use.
type JSONLog struct {
	mu  sync.Mutex // guards enc
	enc *json.Encoder
}

// NewJSONLog writes records to w.
func NewJSONLog(w io.Writer) *JSONLog {
	return &JSONLog{enc: json.NewEncoder(w)}
}

// Write appends rec as one line.
func (l *JSONLog) Write(rec Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.enc.Encode(rec); err != nil {
		return fmt.Errorf("write request record: %w", err)
	}
	return nil
}

// recorder captures the status and body size of a response while passing
// everything through, including flushes (Unwrap, for
// http.ResponseController), so artifact bodies still stream.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err //nolint:wrapcheck // A ResponseWriter wrapper must return the underlying error unchanged.
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
