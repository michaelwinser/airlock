package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFiles embed.FS

var staticFS, _ = fs.Sub(staticFiles, ".") // Serves static/… under /ui/static/….

// page is what every template gets.
type page struct {
	Title  string
	Nav    string // the nav item to mark current
	Viewer viewer
	Flash  string // a result to confirm, from ?done=
	Error  string // a refusal to show above the page
	Data   any
}

type pages struct {
	byName map[string]*template.Template
}

var funcs = template.FuncMap{
	"cell": cellText,
	"when": when,
	"str":  str,
	"list": func(s ...string) []string { return s },
	"decideForm": func(purl, back, csrf string) decideData {
		return decideData{PURL: purl, Back: back, CSRF: csrf}
	},
	"join":  strings.Join,
	"isNum": func(t gen.ReportColumnType) bool { return t == gen.Integer || t == gen.Number },
}

// parsePages parses each page with the layout.
func parsePages() (*pages, error) {
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("web templates: %w", err)
	}
	p := &pages{byName: map[string]*template.Template{}}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if base == "layout" || strings.HasPrefix(base, "_") {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/_*.html", n)
		if err != nil {
			return nil, fmt.Errorf("web template %s: %w", base, err)
		}
		p.byName[base] = t
	}
	return p, nil
}

// render writes the named page, buffered so a template error is a clean
// failure rather than half a page.
func (p *pages) render(w http.ResponseWriter, r *http.Request, status int, name string, pg page) {
	t, ok := p.byName[name]
	if !ok {
		http.Error(w, "no such template: "+name, http.StatusInternalServerError)
		return
	}
	if pg.Viewer.Name == "" {
		pg.Viewer = viewerOf(r.Context())
	}
	if pg.Flash == "" {
		pg.Flash = r.URL.Query().Get("done")
	}
	var b bytes.Buffer
	if err := t.Execute(&b, pg); err != nil {
		http.Error(w, "the page could not be drawn: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = b.WriteTo(w) // Nothing to do if the client has gone.
}

type decideData struct{ PURL, Back, CSRF string }

type statusData struct{ Heading, Detail string }

// status writes an error page.
func (p *pages) status(w http.ResponseWriter, r *http.Request, code int, heading, detail string) {
	p.render(w, r, code, "status", page{Title: heading, Data: statusData{heading, detail}})
}

// cellText renders a report value as JSON decoded it, by column type.
func cellText(v any, typ gen.ReportColumnType) string {
	switch x := v.(type) {
	case nil:
		return "–"
	case string:
		if x == "" {
			return "–"
		}
		if typ == gen.Time {
			if t, err := time.Parse(time.RFC3339, x); err == nil {
				return when(t)
			}
		}
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case []any:
		parts := make([]string, 0, len(x))
		for _, p := range x {
			parts = append(parts, cellText(p, gen.String))
		}
		if len(parts) == 0 {
			return "–"
		}
		return strings.Join(parts, ", ")
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

// when is a time (or a *time.Time) as the UI shows it, in UTC.
func when(v any) string {
	var t time.Time
	switch x := v.(type) {
	case time.Time:
		t = x
	case *time.Time:
		if x != nil {
			t = *x
		}
	}
	if t.IsZero() {
		return "–"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// str is an optional string, or a dash.
func str(v any) string {
	switch x := v.(type) {
	case *string:
		if x != nil && *x != "" {
			return *x
		}
	case string:
		if x != "" {
			return x
		}
	case *float32:
		if x != nil {
			return strconv.FormatFloat(float64(*x), 'f', 1, 32)
		}
	}
	return "–"
}
