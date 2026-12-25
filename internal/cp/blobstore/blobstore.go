// Package blobstore is where the control plane keeps files: exports and
// ledger archive segments (ADR-0019). It uses gocloud.dev/blob, the
// engine's storage layer, configured the same way with one URL:
// file:///path for a directory, s3://bucket?… for S3 or an S3-compatible
// store (endpoint=…&use_path_style=true), with credentials from the AWS_*
// environment variables.
//
// Files are handed out through download links. Where the backend signs
// URLs itself (S3), a link is a presigned URL. Otherwise it is a path
// below /downloads/ that the control plane serves (Handler), carrying the
// key and an expiry signed with the control plane's ed25519 key: the link
// is the credential, so it is short-lived.
package blobstore

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"gocloud.dev/blob"
	_ "gocloud.dev/blob/fileblob" // file:// URLs
	_ "gocloud.dev/blob/s3blob"   // s3:// URLs
	"gocloud.dev/gcerrors"

	"github.com/michaelwinser/airlock/internal/shared/clock"
)

// DownloadPrefix is where the control plane serves download links for
// backends that do not sign URLs.
const DownloadPrefix = "/downloads/"

// ErrNotFound is returned for a key the store does not hold.
var ErrNotFound = errors.New("blobstore: not found")

// ErrBadLink is returned for a download link that is malformed, forged or
// expired.
var ErrBadLink = errors.New("blobstore: the download link is not valid or has expired")

// Options configure a Store.
type Options struct {
	// URL is storage.url: file:///… or s3://….
	URL string
	// SigningKey signs download links the control plane serves.
	SigningKey ed25519.PrivateKey
	Clock      clock.Clock
}

// Store keeps files under keys such as exports/<id>/usage.csv.
type Store struct {
	bucket  *blob.Bucket
	key     ed25519.PrivateKey
	clk     clock.Clock
	presign bool // the backend signs URLs (S3)
}

// Open opens the store at opts.URL.
func Open(ctx context.Context, opts Options) (*Store, error) {
	u, err := url.Parse(opts.URL)
	if err != nil || (u.Scheme != "file" && u.Scheme != "s3") {
		return nil, fmt.Errorf("storage.url %q: want file:///path or s3://bucket", redact(opts.URL))
	}
	if len(opts.SigningKey) != ed25519.PrivateKeySize || opts.Clock == nil {
		return nil, errors.New("blobstore: a signing key and a clock are required")
	}
	target := opts.URL
	if u.Scheme == "file" {
		// The directory is created if missing, and files are written to a
		// temporary name beside their final one, then renamed.
		q := u.Query()
		q.Set("create_dir", "true")
		q.Set("no_tmp_dir", "true")
		u.RawQuery = q.Encode()
		target = u.String()
	}
	b, err := blob.OpenBucket(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("open storage %s: %w", redact(opts.URL), err)
	}
	return &Store{bucket: b, key: opts.SigningKey, clk: opts.Clock, presign: u.Scheme == "s3"}, nil
}

// Close releases the store.
func (s *Store) Close() error { return s.bucket.Close() } //nolint:wrapcheck // Nothing to add.

// Put writes r to key, replacing what is there. The file appears whole or
// not at all.
func (s *Store) Put(ctx context.Context, key, contentType string, r io.Reader) (int64, error) {
	if err := validKey(key); err != nil {
		return 0, err
	}
	// Canceling the writer's context abandons the write, leaving nothing
	// at key.
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	w, err := s.bucket.NewWriter(wctx, key, &blob.WriterOptions{ContentType: contentType})
	if err != nil {
		return 0, fmt.Errorf("write %s: %w", key, err)
	}
	n, err := io.Copy(w, r)
	if err != nil {
		cancel()
		_ = w.Close() // Reports the cancellation, already accounted for.
		return n, fmt.Errorf("write %s: %w", key, err)
	}
	if err := w.Close(); err != nil {
		return n, fmt.Errorf("write %s: %w", key, err)
	}
	return n, nil
}

// Get opens key for reading.
func (s *Store) Get(ctx context.Context, key string) (io.ReadCloser, Info, error) {
	if err := validKey(key); err != nil {
		return nil, Info{}, err
	}
	r, err := s.bucket.NewReader(ctx, key, nil)
	if gcerrors.Code(err) == gcerrors.NotFound {
		return nil, Info{}, ErrNotFound
	}
	if err != nil {
		return nil, Info{}, fmt.Errorf("read %s: %w", key, err)
	}
	return r, Info{Size: r.Size(), ContentType: r.ContentType()}, nil
}

// Info describes a stored file.
type Info struct {
	Size        int64
	ContentType string
}

// Delete removes key; a key that is not there is not an error.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := validKey(key); err != nil {
		return err
	}
	if err := s.bucket.Delete(ctx, key); err != nil && gcerrors.Code(err) != gcerrors.NotFound {
		return fmt.Errorf("delete %s: %w", key, err)
	}
	return nil
}

// Link returns a download link for key, valid for ttl. It is absolute
// for a backend that signs URLs, and otherwise a path below
// DownloadPrefix, relative to the control plane's API address.
func (s *Store) Link(ctx context.Context, key string, ttl time.Duration) (string, time.Time, error) {
	if err := validKey(key); err != nil {
		return "", time.Time{}, err
	}
	expires := s.clk.Now().Add(ttl).Truncate(time.Second)
	if s.presign {
		u, err := s.bucket.SignedURL(ctx, key, &blob.SignedURLOptions{Expiry: ttl})
		if err != nil {
			return "", time.Time{}, fmt.Errorf("sign a link to %s: %w", key, err)
		}
		return u, expires, nil
	}
	return DownloadPrefix + s.token(key, expires), expires, nil
}

// linkContext separates download-link signatures from anything else the
// same key signs.
const linkContext = "airlock-download-v1\n"

func (s *Store) token(key string, expires time.Time) string {
	payload := key + "\n" + strconv.FormatInt(expires.Unix(), 10)
	sig := ed25519.Sign(s.key, []byte(linkContext+payload))
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(payload)) + "." + enc.EncodeToString(sig)
}

// verify returns the key a download token names, if its signature holds
// and it has not expired.
func (s *Store) verify(token string) (string, error) {
	enc := base64.RawURLEncoding
	p, sg, ok := strings.Cut(token, ".")
	payload, err1 := enc.DecodeString(p)
	sig, err2 := enc.DecodeString(sg)
	if !ok || err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return "", ErrBadLink
	}
	if !ed25519.Verify(s.key.Public().(ed25519.PublicKey), []byte(linkContext+string(payload)), sig) { //nolint:forcetypeassert // An ed25519 private key's public half.
		return "", ErrBadLink
	}
	key, exp, ok := strings.Cut(string(payload), "\n")
	unix, err := strconv.ParseInt(exp, 10, 64)
	if !ok || err != nil || validKey(key) != nil {
		return "", ErrBadLink
	}
	if !s.clk.Now().Before(time.Unix(unix, 0)) {
		return "", ErrBadLink
	}
	return key, nil
}

// validKey accepts slash-separated keys of letters, digits, '.', '-' and
// '_', with no empty, "." or ".." segment.
func validKey(key string) error {
	if key == "" || len(key) > 512 || path.Clean(key) != key || strings.HasPrefix(key, "/") {
		return fmt.Errorf("blobstore: invalid key %q", key)
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "." || seg == ".." || seg == "" {
			return fmt.Errorf("blobstore: invalid key %q", key)
		}
		for _, c := range seg {
			if !keyChar(c) {
				return fmt.Errorf("blobstore: invalid key %q", key)
			}
		}
	}
	return nil
}

// redact drops a URL's query, where S3-compatible endpoints sometimes
// carry credentials, and its userinfo (CODE-SEC-1).
func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable URL)"
	}
	u.User, u.RawQuery = nil, ""
	return u.String()
}

func keyChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == '=' // '=' for Hive-style partitions (month=2026-09)
}
