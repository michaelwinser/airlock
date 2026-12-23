package fixtureregistry

import (
	"fmt"
	"net/http"
	"strings"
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

// Server serves the catalog. All documents are built by New; serving is a
// map lookup, so a Server is safe for concurrent use.
type Server struct {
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
	return &Server{docs: out}, nil
}

// ServeHTTP serves GET and HEAD requests for catalog documents.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d, ok := s.docs[r.URL.Path]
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
	out := make([]string, 0, len(s.docs))
	for p := range s.docs {
		out = append(out, p)
	}
	return out
}

func rfc3339(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
