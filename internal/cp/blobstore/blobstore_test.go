package blobstore

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
)

var t0 = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

func newStore(t *testing.T) (*Store, *clocktest.Fake) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	clk := clocktest.New(t0)
	s, err := Open(t.Context(), Options{URL: "file://" + t.TempDir() + "/store", SigningKey: key, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, clk
}

func TestPutGetDelete(t *testing.T) {
	s, _ := newStore(t)
	n, err := s.Put(t.Context(), "exports/x1/usage.csv", "text/csv", strings.NewReader("a,b\n1,2\n"))
	if err != nil || n != 8 {
		t.Fatalf("put: %d %v", n, err)
	}
	r, info, err := s.Get(t.Context(), "exports/x1/usage.csv")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r)
	_ = r.Close()
	if string(body) != "a,b\n1,2\n" || info.Size != 8 || info.ContentType != "text/csv" {
		t.Errorf("got %q %+v", body, info)
	}
	if err := s.Delete(t.Context(), "exports/x1/usage.csv"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Get(t.Context(), "exports/x1/usage.csv"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v, want ErrNotFound", err)
	}
	if err := s.Delete(t.Context(), "exports/x1/usage.csv"); err != nil {
		t.Errorf("deleting what is gone: %v", err)
	}
}

func TestFailedPutLeavesNothing(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Put(t.Context(), "a/b.csv", "text/csv", io.MultiReader(strings.NewReader("part"), errReader{})); err == nil {
		t.Fatal("a failed read was not reported")
	}
	if _, _, err := s.Get(t.Context(), "a/b.csv"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a failed write left something: %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

func TestInvalidKeys(t *testing.T) {
	s, _ := newStore(t)
	for _, k := range []string{"", "/abs", "a/../b", "a//b", "a/./b", "a/", "../x", "a b", "a\\b", "é", strings.Repeat("a", 513)} {
		if _, err := s.Put(t.Context(), k, "", strings.NewReader("x")); err == nil {
			t.Errorf("key %q accepted", k)
		}
	}
	if _, err := s.Put(t.Context(), "ledger/usage_events/month=2026-09/x.parquet", "", strings.NewReader("x")); err != nil {
		t.Errorf("a Hive-style key: %v", err)
	}
}

func TestLink(t *testing.T) {
	s, clk := newStore(t)
	if _, err := s.Put(t.Context(), "exports/x1/usage.csv", "text/csv", strings.NewReader("a,b\n")); err != nil {
		t.Fatal(err)
	}
	link, expires, err := s.Link(t.Context(), "exports/x1/usage.csv", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, DownloadPrefix) || !expires.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("link %q expires %v", link, expires)
	}
	h := s.Handler(slog.New(slog.DiscardHandler))
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return w
	}
	w := get(link)
	if w.Code != http.StatusOK || w.Body.String() != "a,b\n" || w.Header().Get("Content-Type") != "text/csv" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="usage.csv"` {
		t.Errorf("download: %d %q %v", w.Code, w.Body, w.Header())
	}
	// Another key's signature does not open this one.
	other, _, _ := s.Link(t.Context(), "exports/x2/usage.csv", time.Minute)
	payload, _, _ := strings.Cut(strings.TrimPrefix(link, DownloadPrefix), ".")
	_, sig, _ := strings.Cut(strings.TrimPrefix(other, DownloadPrefix), ".")
	if w := get(DownloadPrefix + payload + "." + sig); w.Code != http.StatusForbidden {
		t.Errorf("forged link: %d", w.Code)
	}
	if w := get(DownloadPrefix + "garbage"); w.Code != http.StatusForbidden {
		t.Errorf("garbage link: %d", w.Code)
	}
	// A link for a file that is gone is a 404; an expired one a 403.
	if w := get(other); w.Code != http.StatusNotFound {
		t.Errorf("missing file: %d", w.Code)
	}
	clk.Advance(10 * time.Minute)
	if w := get(link); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "expired") {
		t.Errorf("expired link: %d %q", w.Code, w.Body)
	}
}

func TestOpenRefusesOtherSchemes(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	for _, u := range []string{"gs://b", "http://x", "/plain/path", "s3x://b", "mem://"} {
		if _, err := Open(t.Context(), Options{URL: u, SigningKey: key, Clock: clocktest.New(t0)}); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestRedact(t *testing.T) {
	got := redact("s3://bucket?endpoint=http://minio:9000&secret=x")
	if strings.Contains(got, "secret") || got != "s3://bucket" {
		t.Errorf("redact: %q", got)
	}
}

// FuzzVerify: no token, however malformed, panics or opens a key the
// store did not sign.
func FuzzVerify(f *testing.F) {
	_, key, _ := ed25519.GenerateKey(nil)
	s := &Store{key: key, clk: clocktest.New(t0)}
	f.Add(s.token("exports/x1/usage.csv", t0.Add(time.Hour)))
	f.Add("")
	f.Add(".")
	f.Add("YQ.YQ")
	f.Fuzz(func(t *testing.T, token string) {
		k, err := s.verify(token)
		if err == nil && s.token(k, parseExpiry(t, token)) != token {
			t.Fatalf("verified a token the store did not make: %q", token)
		}
	})
}

func parseExpiry(t *testing.T, token string) time.Time {
	t.Helper()
	p, _, _ := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		t.Fatal(err)
	}
	_, exp, _ := strings.Cut(string(raw), "\n")
	unix, err := strconv.ParseInt(exp, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return time.Unix(unix, 0)
}
