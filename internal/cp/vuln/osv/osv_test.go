package osv_test

import (
	"archive/zip"
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/vuln/osv"
)

const index = `2026-12-23T22:15:04.049468445Z,GHSA-new
2026-12-23T21:15:04Z,MAL-2026-1

2026-12-22T09:00:00Z,GHSA-old
`

func zipOf(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func server(t *testing.T) *osv.Client {
	t.Helper()
	all := zipOf(t, map[string]string{"GHSA-a.json": `{"id":"GHSA-a"}`, "MAL-b.json": `{"id":"MAL-b"}`, "README": "not json"})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /npm/all.zip", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(all) })
	mux.HandleFunc("GET /npm/modified_id.csv", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(index)) })
	mux.HandleFunc("GET /crates.io/RUSTSEC-2026-0001.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"id":"RUSTSEC-2026-0001"}`)) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := osv.New(srv.URL+"/", &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBulk(t *testing.T) {
	t.Parallel()
	var got []string
	err := server(t).Bulk(t.Context(), "npm", func(raw []byte) error { got = append(got, string(raw)); return nil })
	if err != nil || len(got) != 2 {
		t.Fatalf("got %q, %v", got, err)
	}
	stop := errors.New("stop")
	if err := server(t).Bulk(t.Context(), "npm", func([]byte) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("callback error not returned: %v", err)
	}
	if err := server(t).Bulk(t.Context(), "PyPI", func([]byte) error { return nil }); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("missing export: %v", err)
	}
}

func TestChanges(t *testing.T) {
	t.Parallel()
	c := server(t)
	got, err := c.Changes(t.Context(), "npm", time.Date(2026, 12, 23, 21, 15, 4, 0, time.UTC), 10)
	if err != nil || len(got) != 2 || got[0].ID != "GHSA-new" || got[1].ID != "MAL-2026-1" {
		t.Fatalf("changes since 21:15:04: %+v, %v", got, err)
	}
	if _, err := c.Changes(t.Context(), "npm", time.Time{}, 2); !errors.Is(err, osv.ErrTooMany) {
		t.Errorf("over the limit: %v", err)
	}
	raw, err := c.Get(t.Context(), "crates.io", "RUSTSEC-2026-0001")
	if err != nil || !strings.Contains(string(raw), "RUSTSEC") {
		t.Errorf("get: %s, %v", raw, err)
	}
	if _, err := c.Get(t.Context(), "npm", "../../etc/passwd"); err == nil {
		t.Error("an ID with a path was fetched")
	}
}

func TestParseChangesRejectsBadLines(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"not a line", "yesterday,GHSA-x", "2026-12-23T00:00:00Z,../x", "2026-12-23T00:00:00Z,"} {
		if _, err := osv.ParseChanges(strings.NewReader(in), time.Time{}, 10); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestNewRejectsBadURLs(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"", "ftp://x", "osv-vulnerabilities.storage.googleapis.com", "https://"} {
		if _, err := osv.New(u, http.DefaultClient); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func FuzzParseChanges(f *testing.F) {
	f.Add(index)
	f.Fuzz(func(t *testing.T, in string) {
		got, err := osv.ParseChanges(strings.NewReader(in), time.Time{}, 100)
		if err != nil {
			return
		}
		for _, c := range got {
			if c.ID == "" || strings.ContainsAny(c.ID, "/\\") {
				t.Fatalf("bad id accepted: %q", c.ID)
			}
		}
	})
}

func FuzzEachInZip(f *testing.F) {
	f.Add(zipOf(f, map[string]string{"a.json": "{}"}))
	f.Fuzz(func(_ *testing.T, in []byte) {
		_ = osv.EachInZip(bytes.NewReader(in), int64(len(in)), func([]byte) error { return nil })
	})
}
