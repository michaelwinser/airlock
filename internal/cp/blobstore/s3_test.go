//go:build s3

package blobstore

import (
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/clock"
)

// TestRealS3 runs the store against an S3-compatible server (nightly; see
// test/s3/start.sh): S3_URL names its bucket, and the AWS_* variables
// carry credentials, as for the engine.
func TestRealS3(t *testing.T) {
	url := os.Getenv("S3_URL")
	if url == "" {
		t.Skip("S3_URL is not set")
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.Context(), Options{URL: url, SigningKey: key, Clock: clock.Real{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	k := "ledger/usage_events/month=2026-09/usage_events-2026-09.parquet"
	body := strings.Repeat("PAR1 nightly ", 100_000) // Over 1 MB: a multipart upload.
	if n, err := s.Put(t.Context(), k, "application/vnd.apache.parquet", strings.NewReader(body)); err != nil || n != int64(len(body)) {
		t.Fatalf("put: %d %v", n, err)
	}
	t.Cleanup(func() { _ = s.Delete(t.Context(), k) })
	r, info, err := s.Get(t.Context(), k)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if string(got) != body || info.Size != int64(len(body)) {
		t.Errorf("get: %d bytes, info %+v", len(got), info)
	}

	// A link is presigned by S3: fetched with no credentials, it serves
	// the file; tampered with, the server refuses it.
	link, expires, err := s.Link(t.Context(), k, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, "http") || time.Until(expires) > 5*time.Minute+time.Second {
		t.Errorf("link %q, expires %v", link, expires)
	}
	if code, n := fetch(t, link); code != http.StatusOK || n != len(body) {
		t.Errorf("presigned link: %d, %d bytes", code, n)
	}
	if code, _ := fetch(t, strings.Replace(link, "X-Amz-Signature=", "X-Amz-Signature=00", 1)); code != http.StatusForbidden {
		t.Errorf("tampered link: %d, want 403", code)
	}

	if err := s.Delete(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Get(t.Context(), k); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
}

func fetch(t *testing.T, url string) (int, int) {
	t.Helper()
	resp, err := http.Get(url) //nolint:noctx // The test's own link.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, len(b)
}
