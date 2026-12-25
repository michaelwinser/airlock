//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// browser is a person using the web UI: a cookie jar, signed in.
type browser struct {
	t    *testing.T
	c    *http.Client
	csrf string // from the last page read
}

var csrfField = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

// signIn signs a development account (deploy/compose/users.yaml) in.
func signIn(t *testing.T, name string) *browser {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := edgeClient(t)
	c.Jar = jar
	b := &browser{t: t, c: c}
	code, page := b.post("/ui/login", url.Values{"name": {name}, "password": {name + "-dev-password"}})
	if code != 200 || !strings.Contains(page, ">"+name+"<") {
		t.Fatalf("sign in as %s: %d\n%s", name, code, page)
	}
	return b
}

// read reads a page; the caller closes it.
func (b *browser) read(resp *http.Response) (int, string) {
	body, _ := io.ReadAll(resp.Body)
	if m := csrfField.FindSubmatch(body); m != nil {
		b.csrf = string(m[1])
	}
	return resp.StatusCode, string(body)
}

func (b *browser) get(path string) (int, string) {
	b.t.Helper()
	resp := get(b.t, b.c, cpURL()+path, "")
	defer func() { _ = resp.Body.Close() }()
	return b.read(resp)
}

// post submits a form, with the CSRF token of the last page read, and
// follows the redirect.
func (b *browser) post(path string, form url.Values) (int, string) {
	b.t.Helper()
	if b.csrf != "" {
		form.Set("csrf", b.csrf)
	}
	req, err := http.NewRequestWithContext(b.t.Context(), http.MethodPost, cpURL()+path, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	return b.read(resp)
}

// TestWebPagesRender is an M9b exit criterion: every page renders from
// fixture data. A project fetches a version with a fixture advisory;
// a viewer then reads each page, and every report in the catalog.
func TestWebPagesRender(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture packages")
	}
	project := fmt.Sprintf("e2e/web-%d", time.Now().UnixNano())
	const n, purl = "airlock-fixture-hello", "pkg:npm/airlock-fixture-hello"
	if code, body := fetchWith(t, "/npm/"+n+"/-/"+n+"-1.0.0.tgz", project+"~b1"); code != 200 {
		t.Fatalf("fetch: %d %q", code, body)
	}
	c := cpClient(t)
	waitFor(t, "the project's usage", func() bool {
		resp, err := c.ListProjectUsageWithResponse(t.Context(), project, &gen.ListProjectUsageParams{})
		return err == nil && resp.JSON200 != nil && len(resp.JSON200.Items) == 1
	})

	b := signIn(t, "vera")
	pages := map[string][]string{
		"/ui/":                                {"Overview", "Exposure, the last 7 days"},
		"/ui/pending":                         {"Pending approval"},
		"/ui/projects":                        {"Projects"},
		"/ui/projects/" + project:             {project, purl + "@1.0.0", "b1"},
		"/ui/package?purl=" + purl + "@1.0.0": {"state-allowed", project, "AIRLOCK-FIXTURE-NPM-1"},
		"/ui/package?purl=" + purl:            {"Used by", project},
		"/ui/findings?state=all&project=" + url.QueryEscape(project): {"AIRLOCK-FIXTURE-NPM-1"},
		"/ui/reports": {"Version drift"},
	}
	cat, err := c.ListReportsWithResponse(t.Context())
	if err != nil || cat.JSON200 == nil {
		t.Fatalf("catalog: %v", err)
	}
	for _, r := range cat.JSON200.Items {
		pages["/ui/reports/"+r.Name] = []string{r.Title}
	}
	for pg, wants := range pages {
		code, body := b.get(pg)
		if code != 200 {
			t.Errorf("%s: HTTP %d", pg, code)
			continue
		}
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", pg, w)
			}
		}
	}
	if code, body := b.get("/ui/reports/usage-by-ecosystem?project=" + url.QueryEscape(project)); code != 200 || !strings.Contains(body, project) {
		t.Errorf("a report for the project: %d", code)
	}
}
