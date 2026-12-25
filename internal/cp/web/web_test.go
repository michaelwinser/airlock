package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
)

var t0 = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

// fakeAPI answers the /v1 calls the UI makes, for one person, alice.
type fakeAPI struct {
	mu     sync.Mutex
	live   map[string]bool // session tokens
	calls  []string
	report map[string]string // name: columns and rows JSON
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	w.Header().Set("Content-Type", "application/json")
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	problem := func(code int, detail string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "x", "title": http.StatusText(code), "status": code, "detail": detail})
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/sessions" {
		var b struct{ Name, Password string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Name != "alice" || b.Password != "alice's password" {
			problem(401, "wrong name or password")
			return
		}
		f.live["als_alice"] = true
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"token":"als_alice","user":"alice","roles":["approver:security"],"expires_at":"2026-12-26T00:00:00Z"}`)
		return
	}
	if !f.live[tok] {
		problem(401, "the session has ended or expired; sign in again")
		return
	}
	switch {
	case r.URL.Path == "/v1/me":
		_, _ = io.WriteString(w, `{"kind":"user","name":"alice","roles":["approver:security"],"expires_at":"2026-12-26T00:00:00Z"}`)
	case r.Method == http.MethodDelete && r.URL.Path == "/v1/sessions/current":
		delete(f.live, tok)
		w.WriteHeader(204)
	case r.URL.Path == "/v1/status":
		_, _ = io.WriteString(w, `{"version":"v-test","database":{"ok":true,"schema_version":36},"edges":[{"name":"edge-1","last_seen_at":"2026-12-25T11:59:00Z"}]}`)
	case strings.HasPrefix(r.URL.Path, "/v1/reports/"):
		name := strings.TrimPrefix(r.URL.Path, "/v1/reports/")
		body := f.report[name]
		if body == "" {
			body = `"columns":[{"name":"x","type":"string"}],"rows":[]`
		}
		_, _ = io.WriteString(w, `{"name":"`+name+`","title":"t","description":"d","generated_at":"2026-12-25T12:00:00Z",`+body+`}`)
	case r.URL.Path == "/v1/approvals":
		_, _ = io.WriteString(w, `{"items":[{"id":"apr_1","purl":"pkg:npm/hello@2.0.0","state":"open","rules":["org/approve-majors"],"groups":["security"],"requested_by":"dev","reason":"needed for the release","opened_at":"2026-12-25T07:00:00Z"}]}`)
	case r.URL.Path == "/v1/projects":
		_, _ = io.WriteString(w, `{"items":[{"id":"prj_1","path":"team-a/checkout","created_at":"2026-12-20T00:00:00Z"}],"next_cursor":"c2"}`)
	case r.URL.Path == "/v1/projects/team-a/checkout":
		_, _ = io.WriteString(w, `{"id":"prj_1","path":"team-a/checkout","created_at":"2026-12-20T00:00:00Z","registered_at":"2026-12-20T00:00:00Z"}`)
	case r.URL.Path == "/v1/projects/team-a/checkout/usage":
		_, _ = io.WriteString(w, `{"items":[`+usageJSON+`]}`)
	case r.URL.Path == "/v1/projects/team-a/checkout/builds":
		_, _ = io.WriteString(w, `{"items":[{"id":"bld_1","name":"ci-7","identity":"team-a/checkout~ci-7","project":{"id":"prj_1","path":"team-a/checkout"},"versions":3,"metadata":{"branch":"main","commit":"abc123"}}]}`)
	case strings.HasSuffix(r.URL.Path, "/users"):
		_, _ = io.WriteString(w, `{"items":[`+usageJSON+`]}`)
	case strings.HasSuffix(r.URL.Path, "/why"):
		_, _ = io.WriteString(w, `{"purl":"pkg:npm/hello@2.0.0","cooldown":[],"history":[{"at":"2026-12-25T07:00:00Z","cause":"new version","to_state":"pending","to_shadow_state":"pending","matches":[]}],
			"decision":{"id":"d_1","purl":"pkg:npm/hello@2.0.0","state":"pending","shadow_state":"pending","created_at":"2026-12-25T07:00:00Z","updated_at":"2026-12-25T07:00:00Z",
			"matches":[{"rule":"org/approve-majors","effect":"require","mode":"enforce","evidence":["needs approval from security"]}]}}`)
	case r.URL.Path == "/v1/findings":
		if r.URL.Query().Get("project") == "forbidden" {
			problem(403, "vera cannot GET /v1/findings with roles none")
			return
		}
		_, _ = io.WriteString(w, `{"items":[{"id":"f_1","purl":"pkg:npm/hello","version":"1.0.0","summary":"A bad bug","state":"open","first_seen_at":"2026-12-24T00:00:00Z","also_known_as":[],"fixed_in":"1.1.0",
			"advisory":{"id":"GHSA-1","aliases":[],"severity":"high","cvss_score":7.5,"summary":"A bad bug"}}]}`)
	case r.URL.Path == "/v1/reports":
		_, _ = io.WriteString(w, `{"items":[{"name":"exposure","title":"Exposure over time","description":"Per day.","params":["project","since","until"]}]}`)
	default:
		problem(404, "no such endpoint")
	}
}

const usageJSON = `{"project":{"id":"prj_1","path":"team-a/checkout"},"purl":"pkg:npm/hello","version":"1.0.0","first_seen":"2026-12-24T00:00:00Z","last_seen":"2026-12-25T00:00:00Z","build_count":2,"last_build":{"id":"bld_1","name":"ci-7"}}`

func newUI(t *testing.T) (*fakeAPI, *httptest.Server, *http.Client) {
	t.Helper()
	api := &fakeAPI{live: map[string]bool{}, report: map[string]string{
		"pending-age": `"columns":[{"name":"purl","type":"string"},{"name":"version","type":"string"},{"name":"pending_since","type":"time"},{"name":"age_hours","type":"integer"}],
			"rows":[["pkg:npm/<script>x</script>","2.0.0","2026-12-25T07:00:00Z",5]]`,
	}}
	ui, err := New(Options{API: api, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: clocktest.New(t0)})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(ui)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return api, srv, c
}

func get(t *testing.T, c *http.Client, u string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func post(t *testing.T, c *http.Client, u string, v url.Values) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, u, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return string(b)
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	_, srv, c := newUI(t)
	resp := get(t, c, srv.URL+"/ui/")
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/ui/login?next=%2Fui%2F" {
		t.Fatalf("signed out: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	_ = resp.Body.Close()

	resp = post(t, c, srv.URL+"/ui/login", url.Values{"name": {"alice"}, "password": {"wrong"}, "next": {"/ui/"}})
	if b := body(t, resp); resp.StatusCode != 401 || !strings.Contains(b, "wrong name or password") || !strings.Contains(b, `value="alice"`) {
		t.Errorf("wrong password: %d %s", resp.StatusCode, b)
	}
	resp = post(t, c, srv.URL+"/ui/login", url.Values{"name": {"alice"}, "password": {"alice's password"}, "next": {"//evil.example/"}})
	_ = resp.Body.Close()
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/ui/" {
		t.Errorf("sign in: %d %s (an off-site next must not be followed)", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookie := resp.Header.Get("Set-Cookie")
	for _, want := range []string{"airlock_session=als_alice", "Path=/ui/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("cookie %q lacks %s", cookie, want)
		}
	}
}

func signedIn(t *testing.T) (*fakeAPI, *httptest.Server, *http.Client) {
	t.Helper()
	api, srv, c := newUI(t)
	resp := post(t, c, srv.URL+"/ui/login", url.Values{"name": {"alice"}, "password": {"alice's password"}})
	_ = resp.Body.Close()
	if resp.StatusCode != 303 {
		t.Fatalf("sign in: %d", resp.StatusCode)
	}
	return api, srv, c
}

func TestOverview(t *testing.T) {
	t.Parallel()
	api, srv, c := signedIn(t)
	resp := get(t, c, srv.URL+"/ui/")
	b := body(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("overview: %d %s", resp.StatusCode, b)
	}
	for _, want := range []string{"Waiting for approval", "pkg:npm/&lt;script&gt;x&lt;/script&gt;", "2026-12-25 07:00 UTC", "edge-1", ">alice<", "schema 36"} {
		if !strings.Contains(b, want) {
			t.Errorf("overview lacks %q", want)
		}
	}
	if strings.Contains(b, "<script>") {
		t.Error("a report value was not escaped")
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers: %v", resp.Header)
	}
	if !strings.Contains(strings.Join(api.calls, " "), "GET /v1/reports/blocked-fetches?since=2026-12-25") {
		t.Errorf("calls %v", api.calls)
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	api, srv, c := signedIn(t)
	// Signing out needs the form's CSRF token.
	resp := post(t, c, srv.URL+"/ui/logout", url.Values{"csrf": {"forged"}})
	if b := body(t, resp); resp.StatusCode != 403 || !strings.Contains(b, "Form expired") {
		t.Errorf("forged sign-out: %d", resp.StatusCode)
	}
	resp = post(t, c, srv.URL+"/ui/logout", url.Values{"csrf": {csrfFor("als_alice")}})
	_ = resp.Body.Close()
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/ui/login" || api.live["als_alice"] {
		t.Errorf("sign out: %d %s, session live %v", resp.StatusCode, resp.Header.Get("Location"), api.live["als_alice"])
	}
}

func TestEndedSession(t *testing.T) {
	t.Parallel()
	_, srv, c := newUI(t)
	u, _ := url.Parse(srv.URL + "/ui/")
	c.Jar.SetCookies(u, []*http.Cookie{{Name: cookieName, Value: "als_gone", Path: "/ui/"}})
	resp := get(t, c, srv.URL+"/ui/")
	_ = resp.Body.Close()
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/ui/login") || !strings.Contains(resp.Header.Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("ended session: %d %s %s", resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("Set-Cookie"))
	}
	resp = get(t, c, srv.URL+"/ui/nope")
	if b := body(t, resp); resp.StatusCode != 404 || !strings.Contains(b, "No such page") {
		t.Errorf("unknown page: %d", resp.StatusCode)
	}
	resp = get(t, c, srv.URL+"/ui/static/airlock.css")
	if b := body(t, resp); resp.StatusCode != 200 || !strings.Contains(b, "--accent") {
		t.Errorf("css: %d", resp.StatusCode)
	}
}

func TestSafeNext(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"/ui/pending": "/ui/pending", "//evil.example/": "/ui/", "https://evil.example/": "/ui/",
		"/v1/projects": "/ui/", "/ui/\\evil": "/ui/", "": "/ui/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPages(t *testing.T) {
	t.Parallel()
	api, srv, c := signedIn(t)
	for pg, wants := range map[string][]string{
		"/ui/pending":                           {"pkg:npm/hello@2.0.0", "org/approve-majors", "security", "needed for the release", `aria-current="page">Pending`},
		"/ui/projects":                          {`href="/ui/projects/team-a/checkout"`, "observed", "cursor=c2"},
		"/ui/projects/team-a/checkout":          {"registered 2026-12-20", "pkg:npm/hello@1.0.0", "ci-7", "main", "abc123"},
		"/ui/package?purl=pkg:npm/hello@2.0.0":  {"state-pending", "needs approval from security", "new version", "team-a/checkout", "GHSA-1", "7.5"},
		"/ui/package?purl=pkg:npm/hello":        {"Used by", "team-a/checkout"},
		"/ui/findings?severity=high":            {"GHSA-1", "1.1.0", `value="high" selected`},
		"/ui/reports":                           {`href="/ui/reports/exposure"`, "Per day."},
		"/ui/reports/exposure?since=2026-12-20": {"Exposure over time", `name="until"`, `value="2026-12-20"`},
	} {
		resp := get(t, c, srv.URL+pg)
		b := body(t, resp)
		if resp.StatusCode != 200 {
			t.Errorf("%s: %d", pg, resp.StatusCode)
			continue
		}
		for _, w := range wants {
			if !strings.Contains(b, w) {
				t.Errorf("%s lacks %q", pg, w)
			}
		}
	}
	calls := strings.Join(api.calls, " ")
	for _, want := range []string{"GET /v1/approvals?state=open", "GET /v1/findings?package=pkg%3Anpm%2Fhello&state=all", "GET /v1/reports/exposure?since=2026-12-20"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no call %q in %s", want, calls)
		}
	}
	// The API's refusal is the page.
	resp := get(t, c, srv.URL+"/ui/findings?project=forbidden")
	if b := body(t, resp); resp.StatusCode != 403 || !strings.Contains(b, "vera cannot GET /v1/findings") {
		t.Errorf("refused: %d %s", resp.StatusCode, b)
	}
	resp = get(t, c, srv.URL+"/ui/reports/nope")
	if b := body(t, resp); resp.StatusCode != 404 || !strings.Contains(b, "no report nope") {
		t.Errorf("unknown report: %d", resp.StatusCode)
	}
}
