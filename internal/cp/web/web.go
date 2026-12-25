// Package web is the web UI (ADR-0020, DESIGN §4.5), served by airlock-cp
// under /ui/. It is a client of the API (ARCH-PLANE-5): every page is
// rendered from /v1 calls, made in-process through the API's handler as
// the signed-in person, whose session token is the cookie's. It never
// reads the database, and a person sees and may do exactly what their
// roles allow through the API.
//
// Pages are html/template with plain forms (post, then redirect) and no
// JavaScript. The cookie is Secure, HttpOnly and SameSite=Strict, and
// every form carries a CSRF token derived from the session.
package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/shared/clock"
)

// Prefix is where the UI is served.
const Prefix = "/ui/"

// Options configure the UI.
type Options struct {
	// API is the /v1 handler, which the UI calls in-process.
	API   http.Handler
	Log   *slog.Logger
	Clock clock.Clock // nil is the real clock
}

// UI serves the web UI.
type UI struct {
	api   *gen.ClientWithResponses
	log   *slog.Logger
	clock clock.Clock
	pages *pages
	mux   *http.ServeMux
}

// New returns the UI's handler, for Prefix.
func New(opts Options) (*UI, error) {
	c, err := gen.NewClientWithResponses("http://airlock-cp.internal",
		gen.WithHTTPClient(inProcess{opts.API}), gen.WithRequestEditorFn(withToken))
	if err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	p, err := parsePages()
	if err != nil {
		return nil, err
	}
	u := &UI{api: c, log: opts.Log, clock: opts.Clock, pages: p, mux: http.NewServeMux()}
	if u.clock == nil {
		u.clock = clock.Real{}
	}
	u.routes()
	return u, nil
}

func (u *UI) routes() {
	u.mux.Handle("GET /ui/static/", http.StripPrefix("/ui/", http.FileServerFS(staticFS)))
	u.mux.HandleFunc("GET /ui/login", u.loginPage)
	u.mux.HandleFunc("POST /ui/login", u.login)
	u.mux.Handle("POST /ui/logout", u.signedIn(u.logout))
	u.mux.Handle("GET /ui/{$}", u.signedIn(u.overview))
	u.pageRoutes()
	u.actionRoutes()
	u.mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		u.pages.status(w, r, http.StatusNotFound, "No such page", "There is no page at "+r.URL.Path+".")
	})
}

// ServeHTTP implements http.Handler.
func (u *UI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	u.mux.ServeHTTP(w, r)
}

// tokenKey carries the session token in a request's context, for the
// API client.
type tokenKey struct{}

func withToken(ctx context.Context, req *http.Request) error {
	if tok, _ := ctx.Value(tokenKey{}).(string); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return nil
}

// inProcess calls the API's handler directly, without a network hop.
type inProcess struct{ h http.Handler }

func (p inProcess) Do(req *http.Request) (*http.Response, error) {
	rec := &recorder{header: http.Header{}, status: http.StatusOK}
	p.h.ServeHTTP(rec, req)
	return &http.Response{
		Status: http.StatusText(rec.status), StatusCode: rec.status, Header: rec.header,
		Body: io.NopCloser(&rec.body), ContentLength: int64(rec.body.Len()), Request: req,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
	}, nil
}

type recorder struct {
	header http.Header
	status int
	wrote  bool
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.body.Write(b) //nolint:wrapcheck // A bytes.Buffer never fails.
}

// apiError is a call the API refused, with its problem's detail.
type apiError struct {
	status int
	detail string
}

func (e *apiError) Error() string { return e.detail }

// check turns an API response that is not want into an apiError.
func check(status int, body []byte, want int) error {
	if status == want {
		return nil
	}
	var p gen.Problem
	detail := http.StatusText(status)
	if err := jsonUnmarshal(body, &p); err == nil {
		detail = p.Title
		if p.Detail != nil && *p.Detail != "" {
			detail = *p.Detail
		}
	}
	return &apiError{status: status, detail: detail}
}

// fail shows err as a page: the API's own refusal, or a generic error
// (logged) for anything else.
func (u *UI) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		if ae.status == http.StatusUnauthorized {
			clearSession(w)
			http.Redirect(w, r, "/ui/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
			return
		}
		u.pages.status(w, r, ae.status, http.StatusText(ae.status), ae.detail)
		return
	}
	u.log.ErrorContext(r.Context(), "web: page failed", "path", r.URL.Path, "error", err)
	u.pages.status(w, r, http.StatusInternalServerError, "Something went wrong", "The control plane could not show this page; its log says why.")
}

// safeNext keeps a post-sign-in redirect on the UI.
func safeNext(next string) string {
	if !strings.HasPrefix(next, Prefix) || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n") {
		return Prefix
	}
	return next
}
