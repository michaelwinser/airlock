package fixtureregistry

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

const testBase = "http://registry.test"

var testNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func newServer(t *testing.T, now time.Time) *Server {
	t.Helper()
	s, err := New(Options{BaseURL: testBase, Catalog: DefaultCatalog(), Now: now})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func get(t *testing.T, h http.Handler, path, accept string) (int, string, []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes()
}

func mustGet(t *testing.T, h http.Handler, path string) []byte {
	t.Helper()
	code, _, body := get(t, h, path, "")
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d", path, code)
	}
	return body
}

func decode(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
}

func TestNewRejectsBadInput(t *testing.T) {
	t.Parallel()
	pkg := func(eco, name string, versions ...string) Package {
		p := Package{Ecosystem: eco, Name: name}
		for _, v := range versions {
			p.Versions = append(p.Versions, Version{Version: v})
		}
		return p
	}
	tests := []struct {
		name string
		opts Options
		want string
	}{
		{"trailing slash", Options{BaseURL: testBase + "/"}, "trailing slash"},
		{"empty base", Options{}, "must be set"},
		{"unknown ecosystem", Options{BaseURL: testBase, Catalog: Catalog{[]Package{pkg("maven", "x", "1.0.0")}}}, "unknown ecosystem"},
		{"duplicate", Options{BaseURL: testBase, Catalog: Catalog{[]Package{pkg(NPM, "x", "1.0.0"), pkg(NPM, "x", "2.0.0")}}}, "duplicate"},
		{"no versions", Options{BaseURL: testBase, Catalog: Catalog{[]Package{pkg(NPM, "x")}}}, "no versions"},
		{"not semver", Options{BaseURL: testBase, Catalog: Catalog{[]Package{pkg(NPM, "x", "one")}}}, "not semver"},
		{"go without v", Options{BaseURL: testBase, Catalog: Catalog{[]Package{pkg(Golang, "a.test/x", "1.0.0")}}}, "v prefix"},
		{"go uppercase", Options{BaseURL: testBase, Catalog: Catalog{[]Package{pkg(Golang, "a.test/X", "v1.0.0")}}}, "lowercase"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := New(tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("New() error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// Artifact bytes must not depend on the start time, so digests are stable
// across runs and machines.
func TestArtifactsAreDeterministic(t *testing.T) {
	t.Parallel()
	a, b := newServer(t, testNow), newServer(t, testNow.Add(72*time.Hour))
	artifacts := 0
	for _, p := range a.Paths() {
		if !strings.HasSuffix(p, ".tgz") && !strings.HasSuffix(p, ".whl") && !strings.HasSuffix(p, ".zip") &&
			!strings.HasSuffix(p, ".crate") && !strings.HasSuffix(p, ".gem") {
			continue
		}
		artifacts++
		if !bytes.Equal(mustGet(t, a, p), mustGet(t, b, p)) {
			t.Errorf("%s differs between start times", p)
		}
	}
	if artifacts != 12 {
		t.Errorf("found %d artifacts, want 12 (5 ecosystems x 2 versions, and two npm packages no test caches)", artifacts)
	}
}

func TestMethodsAndNotFound(t *testing.T) {
	t.Parallel()
	s := newServer(t, testNow)
	if code, _, _ := get(t, s, "/npm/nope", ""); code != http.StatusNotFound {
		t.Errorf("unknown path = %d, want 404", code)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/npm/airlock-fixture-hello", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want 405", rec.Code)
	}
}

func TestNPM(t *testing.T) {
	t.Parallel()
	s := newServer(t, testNow)
	var doc struct {
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Dist struct{ Tarball, Shasum, Integrity string }
		}
		Time map[string]string
	}
	decode(t, mustGet(t, s, "/npm/airlock-fixture-hello"), &doc)
	if doc.DistTags["latest"] != "1.1.0" {
		t.Errorf("latest = %q, want 1.1.0", doc.DistTags["latest"])
	}
	if got, want := doc.Time["1.1.0"], rfc3339(testNow.Add(-day)); got != want {
		t.Errorf("time[1.1.0] = %q, want %q", got, want)
	}
	dist := doc.Versions["1.1.0"].Dist
	tgz := mustGet(t, s, strings.TrimPrefix(dist.Tarball, testBase))
	if dist.Integrity != sha512Integrity(tgz) || dist.Shasum != sha1Hex(tgz) {
		t.Error("dist hashes do not match the tarball")
	}
	files := untarGz(t, tgz)
	if !strings.Contains(files["package/package.json"], `"version": "1.1.0"`) {
		t.Errorf("package.json = %s", files["package/package.json"])
	}
}

func TestPyPI(t *testing.T) {
	t.Parallel()
	s := newServer(t, testNow)
	_, ctype, html := get(t, s, "/pypi/simple/airlock-fixture-hello/", "text/html")
	if !strings.HasPrefix(ctype, "text/html") {
		t.Errorf("simple content type = %q", ctype)
	}
	_, ctype, js := get(t, s, "/pypi/simple/airlock-fixture-hello/", pep691JSON+", text/html;q=0.1")
	if ctype != pep691JSON {
		t.Fatalf("PEP 691 content type = %q", ctype)
	}
	var simple struct {
		Files []struct {
			Filename, URL string
			Hashes        map[string]string
			UploadTime    string `json:"upload-time"`
		}
	}
	decode(t, js, &simple)
	if len(simple.Files) != 2 {
		t.Fatalf("files = %d, want 2", len(simple.Files))
	}
	f := simple.Files[1]
	whl := mustGet(t, s, strings.TrimPrefix(f.URL, testBase))
	if f.Hashes["sha256"] != sha256Hex(whl) || !strings.Contains(string(html), f.URL+"#sha256="+sha256Hex(whl)) {
		t.Error("simple index hash does not match the wheel")
	}
	if f.UploadTime != rfc3339(testNow.Add(-day)) {
		t.Errorf("upload-time = %q", f.UploadTime)
	}
	checkWheelRecord(t, whl)

	var api struct {
		Releases map[string][]struct {
			UploadTime string `json:"upload_time_iso_8601"`
		}
	}
	decode(t, mustGet(t, s, "/pypi/pypi/airlock-fixture-hello/json"), &api)
	if got := api.Releases["1.0.0"][0].UploadTime; got != rfc3339(testNow.Add(-365*day)) {
		t.Errorf("JSON API upload time = %q", got)
	}
}

func checkWheelRecord(t *testing.T, whl []byte) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(whl), int64(len(whl)))
	if err != nil {
		t.Fatalf("open wheel: %v", err)
	}
	contents := map[string]string{}
	var record string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		contents[f.Name] = string(b)
		if strings.HasSuffix(f.Name, ".dist-info/RECORD") {
			record = string(b)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(record), "\n") {
		parts := strings.Split(line, ",")
		if parts[1] == "" { // RECORD lists itself without a hash.
			continue
		}
		if want := recordHash(contents[parts[0]]); parts[1] != want {
			t.Errorf("RECORD hash for %s = %s, want %s", parts[0], parts[1], want)
		}
	}
}

func TestGo(t *testing.T) {
	t.Parallel()
	s := newServer(t, testNow)
	const prefix = "/go/fixtures.airlock.test/hello/@v/"
	if got := string(mustGet(t, s, prefix+"list")); got != "v1.0.0\nv1.1.0\n" {
		t.Errorf("list = %q", got)
	}
	var info struct{ Version, Time string }
	decode(t, mustGet(t, s, "/go/fixtures.airlock.test/hello/@latest"), &info)
	if info.Version != "v1.1.0" || info.Time != rfc3339(testNow.Add(-day)) {
		t.Errorf("@latest = %+v", info)
	}
	z := mustGet(t, s, prefix+"v1.1.0.zip")
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	want := []string{"fixtures.airlock.test/hello@v1.1.0/go.mod", "fixtures.airlock.test/hello@v1.1.0/hello.go"}
	if diff := cmp.Diff(want, names); diff != "" {
		t.Errorf("zip entries (-want +got):\n%s", diff)
	}
}

func TestCargo(t *testing.T) {
	t.Parallel()
	s := newServer(t, testNow)
	var config struct{ DL string }
	decode(t, mustGet(t, s, "/cargo/index/config.json"), &config)
	if config.DL != testBase+"/cargo/dl/{crate}/{crate}-{version}.crate" {
		t.Errorf("dl = %q", config.DL)
	}
	lines := strings.Split(strings.TrimSpace(string(mustGet(t, s, "/cargo/index/ai/rl/airlock-fixture-hello"))), "\n")
	var entry struct{ Vers, Cksum, Pubtime string }
	decode(t, []byte(lines[1]), &entry)
	crate := mustGet(t, s, "/cargo/dl/airlock-fixture-hello/airlock-fixture-hello-1.1.0.crate")
	if entry.Vers != "1.1.0" || entry.Cksum != sha256Hex(crate) || entry.Pubtime != rfc3339(testNow.Add(-day)) {
		t.Errorf("index entry %+v does not match crate", entry)
	}
	if _, ok := untarGz(t, crate)["airlock-fixture-hello-1.1.0/Cargo.toml"]; !ok {
		t.Error("crate has no Cargo.toml")
	}
}

func TestCargoIndexPath(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"a": "1/a", "ab": "2/ab", "abc": "3/a/abc", "serde": "se/rd/serde"} {
		if got := cargoIndexPath(name); got != want {
			t.Errorf("cargoIndexPath(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestGem(t *testing.T) {
	t.Parallel()
	s := newServer(t, testNow)
	info := mustGet(t, s, "/gem/info/airlock-fixture-hello")
	versions := string(mustGet(t, s, "/gem/versions"))
	if !strings.Contains(versions, "airlock-fixture-hello 1.0.0,1.1.0 "+md5Hex(info)+"\n") {
		t.Errorf("versions file does not carry the info MD5:\n%s", versions)
	}
	gem := mustGet(t, s, "/gem/gems/airlock-fixture-hello-1.1.0.gem")
	if !strings.Contains(string(info), "1.1.0 |checksum:"+sha256Hex(gem)) {
		t.Error("info checksum does not match the gem")
	}
	outer := untar(t, gem)
	zr, err := gzip.NewReader(strings.NewReader(outer["metadata.gz"]))
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := io.ReadAll(zr)
	if !strings.Contains(string(spec), "name: airlock-fixture-hello\n") || !strings.Contains(string(spec), "version: 1.1.0\n") {
		t.Errorf("gemspec:\n%s", spec)
	}
	var api []struct{ Number, CreatedAt string }
	decode(t, mustGet(t, s, "/gem/api/v1/versions/airlock-fixture-hello.json"), &api)
	if api[0].Number != "1.1.0" {
		t.Errorf("versions API is not newest first: %+v", api)
	}
}

func untar(t *testing.T, b []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		body, _ := io.ReadAll(tr)
		out[h.Name] = string(body)
	}
}

func untarGz(t *testing.T, b []byte) map[string]string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	return untar(t, raw)
}

func TestOSV(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	o, err := NewOSV(func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		o.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	if idx := get("/osv/npm/modified_id.csv"); !strings.HasSuffix(idx, ",AIRLOCK-FIXTURE-NPM-1\n") {
		t.Errorf("npm index %q", idx)
	}
	if rec := get("/osv/crates.io/AIRLOCK-FIXTURE-CRATES-IO-1.json"); !strings.Contains(rec, `"fixed":"1.1.0"`) {
		t.Errorf("cargo record %s", rec)
	}
	if z := get("/osv/Go/all.zip"); !strings.HasPrefix(z, "PK") {
		t.Error("all.zip is not a zip")
	}
	post := httptest.NewRecorder()
	o.ServeHTTP(post, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/osv/-/advisories",
		strings.NewReader(`{"id":"AIRLOCK-FIXTURE-NPM-1","withdrawn":"2026-12-23T12:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"x"}}]}`)))
	if post.Code != http.StatusOK || !strings.Contains(post.Body.String(), `"modified":"2026-12-23T12:00:00Z"`) {
		t.Errorf("publish: %d %s", post.Code, post.Body)
	}
	if idx := get("/osv/npm/modified_id.csv"); !strings.HasPrefix(idx, "2026-12-23T12:00:00Z,AIRLOCK-FIXTURE-NPM-1\n") {
		t.Errorf("index after publish %q", idx)
	}
}

func TestWebhooks(t *testing.T) {
	t.Parallel()
	h := &Webhooks{}
	post := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/", strings.NewReader(`{"id":"evt_1"}`))
	post.Header.Set("Airlock-Event", "finding.created")
	post.Header.Set("Airlock-Delivery", "evt_1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, post)
	if w.Code != http.StatusNoContent {
		t.Fatalf("post: %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhooks/", strings.NewReader("not json")))
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad body: %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/webhooks/", nil))
	if got := w.Body.String(); got != `[{"event":"finding.created","delivery":"evt_1","body":{"id":"evt_1"},"raw":"{\"id\":\"evt_1\"}"}]` {
		t.Errorf("list %s", got)
	}
}

func TestPublish(t *testing.T) {
	t.Parallel()
	s := newServer(t, testNow)
	at := testNow.Add(time.Hour)
	h := s.PublishHandler(func() time.Time { return at })
	for _, body := range []string{
		`{"ecosystem":"npm","name":"airlock-fixture-hello","version":"1.2.0"}`,
		`{"ecosystem":"npm","name":"airlock-fixture-new","version":"0.1.0"}`,
		`{"ecosystem":"npm","name":"airlock-fixture-new","version":"0.1.0"}`, // again: nothing changes
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_fixture/publish", strings.NewReader(body)))
		if w.Code != http.StatusNoContent {
			t.Fatalf("publish %s: %d %s", body, w.Code, w.Body)
		}
	}
	var doc struct {
		DistTags map[string]string `json:"dist-tags"`
		Time     map[string]string
	}
	decode(t, mustGet(t, s, "/npm/airlock-fixture-hello"), &doc)
	if doc.DistTags["latest"] != "1.2.0" || doc.Time["1.2.0"] != rfc3339(at) {
		t.Errorf("after publishing 1.2.0: %+v", doc)
	}
	if code, _, _ := get(t, s, "/npm/airlock-fixture-new/-/airlock-fixture-new-0.1.0.tgz", ""); code != http.StatusOK {
		t.Errorf("new package's tarball: %d", code)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_fixture/publish", strings.NewReader(`{"ecosystem":"npm","name":"x","version":"not-semver"}`)))
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad version: %d", w.Code)
	}
}
