package admission

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/obs"
	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// FetchPath is where scanners fetch an artifact the edge has them scan
// again, on the admission listener, by a link only the scanner is given.
const FetchPath = "/_airlock/scan-fetch"

// RescanOptions are a Rescanner's dependencies.
type RescanOptions struct {
	Scanners []Scanner
	HTTP     *http.Client // calls scanners
	// Engine is where artifacts are fetched from, by the path package
	// clients fetched them at; EngineHTTP fetches them.
	Engine     *url.URL
	EngineHTTP *http.Client
	// LinkBase is how scanners reach the admission listener, where they
	// fetch the artifact (FetchPath).
	LinkBase string
	Dir      string        // where an artifact waits for its scan
	MaxBytes int64         // the largest artifact it scans again
	LinkTTL  time.Duration // how long a scanner may take to fetch it
	Verdicts func([]ScanVerdict)
	Clock    clock.Clock
	Log      *slog.Logger
}

// Rescanner has scanners scan again what the control plane asks
// (snapshot scans.requested, DESIGN §7.6): it fetches the artifact from
// the engine, which serves it from its cache, gives the scanner a link to
// it of its own, and ships the verdict. It works through one request at a
// time, and each once per process.
type Rescanner struct {
	opts  RescanOptions
	queue chan snapshot.ScanRequest

	mu    sync.Mutex
	last  *snapshot.Scans      // the latest requests, read again every RetryEvery
	seen  map[string]bool      // requests queued or done
	retry map[string]time.Time // requests that failed, by when to try again
	links map[string]link      // token to the artifact it serves
}

// RetryEvery is how often requests that failed are tried again: a
// scanner that erred, or an engine that could not be reached.
const RetryEvery = 10 * time.Minute

type link struct {
	file    string
	expires time.Time
}

// maxQueued bounds the requests waiting: those that do not fit wait for
// the next snapshot.
const maxQueued = 1000

// NewRescanner returns a Rescanner; Run works through its requests.
func NewRescanner(opts RescanOptions) *Rescanner {
	if opts.LinkTTL <= 0 {
		opts.LinkTTL = 5 * time.Minute
	}
	return &Rescanner{
		opts: opts, queue: make(chan snapshot.ScanRequest, maxQueued),
		seen: map[string]bool{}, retry: map[string]time.Time{}, links: map[string]link{},
	}
}

func requestKey(r snapshot.ScanRequest) string {
	return r.PURL + " " + r.Scanner + " " + r.Since.UTC().Format(time.RFC3339Nano)
}

// Request queues the requests of scanners this edge has that are not
// queued or done yet. It does not block.
func (r *Rescanner) Request(s *snapshot.Scans) {
	if s == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = s
	now := r.opts.Clock.Now()
	for _, req := range s.Requested {
		k := requestKey(req)
		if _, ok := r.scanner(req); !ok || r.seen[k] || now.Before(r.retry[k]) {
			continue
		}
		select {
		case r.queue <- req:
			r.seen[requestKey(req)] = true
		default:
			return // Full: the rest wait for the next snapshot.
		}
	}
}

func (r *Rescanner) scanner(req snapshot.ScanRequest) (Scanner, bool) {
	eco, _, _ := strings.Cut(strings.TrimPrefix(req.PURL, "pkg:"), "/")
	i := slices.IndexFunc(r.opts.Scanners, func(s Scanner) bool {
		return s.Name == req.Scanner && (len(s.Ecosystems) == 0 || slices.Contains(s.Ecosystems, eco))
	})
	if i < 0 {
		return Scanner{}, false
	}
	return r.opts.Scanners[i], true
}

// Run works through requests until ctx is done. Every minute it reads
// the latest requests again, for those due a retry.
func (r *Rescanner) Run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			r.mu.Lock()
			last := r.last
			r.mu.Unlock()
			r.Request(last)
		case req := <-r.queue:
			retry, err := r.rescan(ctx, req)
			if err != nil {
				r.opts.Log.WarnContext(ctx, "rescan skipped", "purl", req.PURL, "scanner", req.Scanner, "retry", retry, obs.KeyErr, err)
			}
			if retry {
				r.mu.Lock()
				delete(r.seen, requestKey(req))
				r.retry[requestKey(req)] = r.opts.Clock.Now().Add(RetryEvery)
				r.mu.Unlock()
			}
		}
	}
}

// errNotHeld is an artifact the engine would not serve.
var errNotHeld = errors.New("the engine did not serve the artifact")

// rescan carries out one request. It reports whether to try it again:
// after an error verdict, or when the engine could not be asked.
func (r *Rescanner) rescan(ctx context.Context, req snapshot.ScanRequest) (bool, error) {
	s, _ := r.scanner(req)
	pkg, version, ok := cutVersion(req.PURL)
	if !ok || !validPath(req.Path) {
		return false, fmt.Errorf("request for %q at %q is not usable", req.PURL, req.Path)
	}
	file, size, err := r.fetch(ctx, req.Path)
	if err != nil {
		return !errors.Is(err, errNotHeld), err
	}
	defer func() { _ = os.Remove(file) }()
	token := r.link(file)
	defer r.unlink(token)
	eco, name, _ := strings.Cut(strings.TrimPrefix(pkg, "pkg:"), "/")
	if n, err := url.PathUnescape(name); err == nil {
		name = n
	}
	body, err := json.Marshal(rescanRequest{
		Request:     Request{Ecosystem: eco, Name: name, Version: version, Filename: req.Filename, PURL: req.PURL, Size: size},
		ContentType: "application/octet-stream", FetchURL: strings.TrimSuffix(r.opts.LinkBase, "/") + FetchPath + "?t=" + token,
	})
	if err != nil {
		return false, fmt.Errorf("encode scan request: %w", err)
	}
	start := r.opts.Clock.Now()
	v := callScanner(ctx, r.opts.HTTP, s, body)
	v.Scanner, v.Ecosystem, v.Package, v.Version, v.Filename, v.Size = s.Name, eco, pkg, version, req.Filename, size
	v.Took = r.opts.Clock.Now().Sub(start)
	if r.opts.Verdicts != nil {
		r.opts.Verdicts([]ScanVerdict{v})
	}
	r.opts.Log.InfoContext(ctx, "rescanned", "purl", req.PURL, "scanner", s.Name, "outcome", v.Outcome)
	return v.Outcome == ScanError, nil
}

// rescanRequest is the engine's scanner request, as the edge makes it.
type rescanRequest struct {
	Request
	ContentType string `json:"content_type"`
	FetchURL    string `json:"fetch_url"`
}

// validPath is a path the edge serves packages at: absolute, without a
// query, dot segments or a host.
func validPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && !strings.ContainsAny(p, "?#\\") &&
		!slices.Contains(strings.Split(p, "/"), "..") && !strings.HasPrefix(p, "/_")
}

func cutVersion(purl string) (string, string, bool) {
	i := strings.LastIndex(purl, "@")
	if i <= 0 || i == len(purl)-1 || !strings.HasPrefix(purl, "pkg:") {
		return "", "", false
	}
	return purl[:i], purl[i+1:], true
}

// fetch copies the artifact at path from the engine to a file of its
// own, returning the file and its size.
func (r *Rescanner) fetch(ctx context.Context, path string) (string, int64, error) {
	u := *r.opts.Engine
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", 0, fmt.Errorf("fetch artifact: %w", err)
	}
	resp, err := r.opts.EngineHTTP.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("fetch artifact from the engine: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("%w: HTTP %d", errNotHeld, resp.StatusCode)
	}
	f, err := os.CreateTemp(r.opts.Dir, "rescan-*")
	if err != nil {
		return "", 0, fmt.Errorf("stage artifact: %w", err)
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, r.opts.MaxBytes+1))
	err = errors.Join(err, f.Close())
	switch {
	case err != nil:
		_ = os.Remove(f.Name())
		return "", 0, fmt.Errorf("stage artifact: %w", err)
	case n > r.opts.MaxBytes:
		_ = os.Remove(f.Name())
		return "", 0, fmt.Errorf("the artifact is over %d bytes", r.opts.MaxBytes)
	}
	return f.Name(), n, nil
}

func (r *Rescanner) link(file string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // Never fails (crypto/rand).
	token := hex.EncodeToString(b)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.links[token] = link{file: file, expires: r.opts.Clock.Now().Add(r.opts.LinkTTL)}
	return token
}

func (r *Rescanner) unlink(token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.links, token)
}

// ServeHTTP serves an artifact being scanned again to the scanner that
// has its link, while the scan lasts and at most LinkTTL.
func (r *Rescanner) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	r.mu.Lock()
	l, ok := r.links[req.URL.Query().Get("t")]
	r.mu.Unlock()
	if !ok || r.opts.Clock.Now().After(l.expires) {
		http.Error(w, "no such artifact, or its link expired", http.StatusNotFound)
		return
	}
	f, err := os.Open(l.file)
	if err != nil {
		http.Error(w, "the artifact is gone", http.StatusNotFound)
		return
	}
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, req, "", time.Time{}, f)
}
