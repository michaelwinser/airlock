// Package osv reads OSV's public data export (https://google.github.io/osv.dev/data/):
// per ecosystem, all.zip holds every advisory, modified_id.csv lists each
// advisory's ID and last modification, newest first, and <ID>.json is one
// advisory.
//
// Outbound dependency: the export's base URL (vuln.osv.url). Every request
// has a deadline (Client's HTTP timeout and the caller's context), and
// every response is size-capped. Failure: the caller's sync fails and is
// retried; advisories already stored are kept.
package osv

import (
	"archive/zip"
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Limits. OSV's largest export (npm) is about 230 MB zipped.
const (
	maxBulk     = 2 << 30  // all.zip
	maxIndex    = 64 << 20 // modified_id.csv
	maxRecord   = 4 << 20  // one advisory, also inside all.zip
	maxEntries  = 2_000_000
	bulkTimeout = 30 * time.Minute
)

// Client reads one OSV export.
type Client struct {
	base *url.URL
	http *http.Client
}

// New returns a Client for the export at base, such as
// https://osv-vulnerabilities.storage.googleapis.com. hc must have a
// timeout for metadata requests; bulk downloads get up to 30 minutes.
func New(base string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(strings.TrimSuffix(base, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("osv url %q is not an http(s) URL", base)
	}
	return &Client{base: u, http: hc}, nil
}

func (c *Client) url(ecosystem, file string) string {
	return c.base.JoinPath(url.PathEscape(ecosystem), url.PathEscape(file)).String()
}

func (c *Client) get(ctx context.Context, hc *http.Client, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("osv: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close() // Already failing.
		return nil, fmt.Errorf("osv: GET %s: %s", u, resp.Status)
	}
	return resp, nil
}

// Bulk downloads the ecosystem's all.zip to a temporary file, then calls
// fn with each advisory's JSON, stopping at fn's first error.
func (c *Client) Bulk(ctx context.Context, ecosystem string, fn func(raw []byte) error) error {
	ctx, cancel := context.WithTimeout(ctx, bulkTimeout)
	defer cancel()
	hc := *c.http
	hc.Timeout = bulkTimeout
	resp, err := c.get(ctx, &hc, c.url(ecosystem, "all.zip"))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // Read to the end or abandoned.
	f, err := os.CreateTemp("", "osv-*.zip")
	if err != nil {
		return fmt.Errorf("osv: %w", err)
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }() // Best effort: a temporary file.
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxBulk+1))
	if err != nil {
		return fmt.Errorf("osv: download %s all.zip: %w", ecosystem, err)
	}
	if n > maxBulk {
		return fmt.Errorf("osv: %s all.zip is over %d bytes", ecosystem, int64(maxBulk))
	}
	return EachInZip(f, n, fn)
}

// EachInZip calls fn with each .json entry of a zip archive.
func EachInZip(r io.ReaderAt, size int64, fn func(raw []byte) error) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("osv: read zip: %w", err)
	}
	if len(zr.File) > maxEntries {
		return fmt.Errorf("osv: zip has %d entries, over %d", len(zr.File), maxEntries)
	}
	for _, zf := range zr.File {
		if !strings.HasSuffix(zf.Name, ".json") || zf.FileInfo().IsDir() {
			continue
		}
		raw, err := readEntry(zf)
		if err != nil {
			return err
		}
		if err := fn(raw); err != nil {
			return err
		}
	}
	return nil
}

func readEntry(zf *zip.File) ([]byte, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, fmt.Errorf("osv: zip entry %s: %w", zf.Name, err)
	}
	defer func() { _ = rc.Close() }() // Read-only.
	raw, err := io.ReadAll(io.LimitReader(rc, maxRecord+1))
	if err != nil {
		return nil, fmt.Errorf("osv: zip entry %s: %w", zf.Name, err)
	}
	if len(raw) > maxRecord {
		return nil, fmt.Errorf("osv: zip entry %s is over %d bytes", zf.Name, maxRecord)
	}
	return raw, nil
}

// Change is one line of modified_id.csv.
type Change struct {
	ID       string
	Modified time.Time
}

// ErrTooMany reports more changes than the caller asked for at most; the
// caller should bootstrap from all.zip instead.
var ErrTooMany = errors.New("osv: more changes than the limit")

// Changes returns the advisories modified at or after since, newest first,
// at most limit of them.
func (c *Client) Changes(ctx context.Context, ecosystem string, since time.Time, limit int) ([]Change, error) {
	resp, err := c.get(ctx, c.http, c.url(ecosystem, "modified_id.csv"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // Read-only; may stop early.
	return ParseChanges(io.LimitReader(resp.Body, maxIndex), since, limit)
}

// ParseChanges reads modified_id.csv ("<RFC 3339 time>,<ID>" per line,
// newest first) up to the first line older than since.
func ParseChanges(r io.Reader, since time.Time, limit int) ([]Change, error) {
	var out []Change
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		ts, id, ok := strings.Cut(line, ",")
		if !ok || !validID(id) {
			return nil, fmt.Errorf("osv: modified_id.csv: bad line %q", truncate(line))
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, fmt.Errorf("osv: modified_id.csv: bad time in %q", truncate(line))
		}
		if t.Before(since) {
			break
		}
		if len(out) == limit {
			return nil, ErrTooMany
		}
		out = append(out, Change{ID: id, Modified: t.UTC()})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("osv: modified_id.csv: %w", err)
	}
	return out, nil
}

// Get returns one advisory's JSON.
func (c *Client) Get(ctx context.Context, ecosystem, id string) ([]byte, error) {
	if !validID(id) {
		return nil, fmt.Errorf("osv: bad advisory id %q", truncate(id))
	}
	resp, err := c.get(ctx, c.http, c.url(ecosystem, id+".json"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // Read-only.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRecord+1))
	if err != nil {
		return nil, fmt.Errorf("osv: get %s: %w", id, err)
	}
	if len(raw) > maxRecord {
		return nil, fmt.Errorf("osv: %s is over %d bytes", id, maxRecord)
	}
	return raw, nil
}

// validID accepts OSV IDs (letters, digits, "-", "_", ".", ":"), so an ID
// read from the index cannot change the path it is fetched from.
func validID(id string) bool {
	if id == "" || len(id) > 128 || id[0] == '.' {
		return false
	}
	for _, r := range id {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.:", r)
		if !ok {
			return false
		}
	}
	return true
}

func truncate(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}
