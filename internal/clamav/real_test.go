//go:build clamav

package clamav

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// TestRealClamd runs the adapter against a real clamd at CLAMD_ADDRESS
// (host:port), loaded with test/clamav/airlock-test.ndb, which finds the
// EICAR test signature as Airlock.Test.EICAR (the nightly job; locally:
// docs/configuration.md, "airlock-clamav"). It scans an npm-style tarball
// with EICAR inside, which clamd unpacks, and a clean one.
func TestRealClamd(t *testing.T) {
	addr := os.Getenv("CLAMD_ADDRESS")
	if addr == "" {
		t.Skip("CLAMD_ADDRESS is not set")
	}
	tgz := func(content string) []byte {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: "package/index.js", Mode: 0o644, Size: int64(len(content))})
		_, _ = io.WriteString(tw, content)
		_ = tw.Close()
		_ = gz.Close()
		return b.Bytes()
	}
	files := map[string][]byte{"/infected.tgz": tgz("// test\n" + Eicar + "\n"), "/clean.tgz": tgz("module.exports = 1\n")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(files[r.URL.Path]) }))
	t.Cleanup(srv.Close)
	s := server(addr, 1<<20)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
	if w.Code != 200 {
		t.Fatalf("healthz: %d %s", w.Code, w.Body)
	}
	code, body := scan(t, s, "s3cr3t", srv.URL+"/infected.tgz")
	var a Answer
	if err := json.Unmarshal([]byte(body), &a); code != 200 || err != nil || a.Allowed || a.Reason != "Airlock.Test.EICAR.UNOFFICIAL FOUND" {
		t.Errorf("infected: %d %s", code, body)
	}
	if code, body := scan(t, s, "s3cr3t", srv.URL+"/clean.tgz"); code != 200 || !bytes.Contains([]byte(body), []byte(`"allowed":true`)) {
		t.Errorf("clean: %d %s", code, body)
	}
}
