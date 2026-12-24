package fixtureregistry

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Options configure a Server.
type Options struct {
	// BaseURL is the URL clients and the engine use to reach the server,
	// without a trailing slash. Absolute links in metadata are built from it.
	BaseURL string
	// Catalog lists the packages to serve.
	Catalog Catalog
	// Now is the reference time for publish ages.
	Now time.Time
}

// Server serves the catalog. Documents are built by New, and again by
// Publish; serving is a map lookup, so a Server is safe for concurrent
// use.
type Server struct {
	opts Options
	mu   sync.RWMutex
	docs map[string]doc
}

// doc is one response body. alt, when set, is served instead when the client
// asks for alt.contentType in its Accept header (PEP 691 content negotiation).
type doc struct {
	contentType string
	body        []byte
	alt         *doc
}

type docs map[string]doc

func (d docs) add(path, contentType string, body []byte) {
	d[path] = doc{contentType: contentType, body: body}
}

// builder builds the documents of one ecosystem from its packages.
type builder func(base string, pkgs []Package, now time.Time, out docs) error

var builders = map[string]builder{
	NPM:    buildNPM,
	PyPI:   buildPyPI,
	Golang: buildGo,
	Cargo:  buildCargo,
	Gem:    buildGem,
}

// New builds every document in the catalog.
func New(o Options) (*Server, error) {
	if err := o.Catalog.validate(); err != nil {
		return nil, fmt.Errorf("invalid catalog: %w", err)
	}
	if o.BaseURL == "" || strings.HasSuffix(o.BaseURL, "/") {
		return nil, fmt.Errorf("base URL %q must be set and have no trailing slash", o.BaseURL)
	}
	out, err := build(o)
	if err != nil {
		return nil, err
	}
	return &Server{opts: o, docs: out}, nil
}

func build(o Options) (docs, error) {
	byEco := map[string][]Package{}
	for _, p := range o.Catalog.Packages {
		byEco[p.Ecosystem] = append(byEco[p.Ecosystem], p)
	}
	out := docs{}
	for eco, build := range builders {
		if err := build(o.BaseURL, byEco[eco], o.Now, out); err != nil {
			return nil, fmt.Errorf("build %s: %w", eco, err)
		}
	}
	return out, nil
}

// Publish adds a version to the catalog, published at the given time
// (now, for a release that just appeared), adding the package if it is
// new, and rebuilds every document. Publishing a version again changes
// nothing.
func (s *Server) Publish(ecosystem, name, version string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.opts
	o.Catalog.Packages = append([]Package(nil), o.Catalog.Packages...)
	i := slices.IndexFunc(o.Catalog.Packages, func(p Package) bool { return p.Ecosystem == ecosystem && p.Name == name })
	if i < 0 {
		o.Catalog.Packages = append(o.Catalog.Packages, Package{Ecosystem: ecosystem, Name: name, Unseeded: true})
		i = len(o.Catalog.Packages) - 1
	}
	p := o.Catalog.Packages[i]
	if slices.ContainsFunc(p.Versions, func(v Version) bool { return v.Version == version }) {
		return nil
	}
	p.Versions = append(append([]Version(nil), p.Versions...), Version{Version: version, Age: o.Now.Sub(at)})
	o.Catalog.Packages[i] = p
	if err := o.Catalog.validate(); err != nil {
		return fmt.Errorf("invalid catalog: %w", err)
	}
	out, err := build(o)
	if err != nil {
		return err
	}
	s.opts, s.docs = o, out
	return nil
}

// PublishHandler serves POST /_fixture/publish: {"ecosystem", "name",
// "version"}, published now (clock.Now), for tests of new releases.
func (s *Server) PublishHandler(now func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct{ Ecosystem, Name, Version string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.Publish(req.Ecosystem, req.Name, req.Version, now()); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// ServeHTTP serves GET and HEAD requests for catalog documents.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	d, ok := s.docs[r.URL.Path]
	s.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	if d.alt != nil && strings.Contains(r.Header.Get("Accept"), d.alt.contentType) {
		d = *d.alt
	}
	w.Header().Set("Content-Type", d.contentType)
	w.Header().Set("ETag", `"`+sha256Hex(d.body)[:32]+`"`)
	http.ServeContent(w, r, "", time.Time{}, strings.NewReader(string(d.body)))
}

// Paths returns every served path, for tests and debugging.
func (s *Server) Paths() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.docs))
	for p := range s.docs {
		out = append(out, p)
	}
	return out
}

func rfc3339(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
