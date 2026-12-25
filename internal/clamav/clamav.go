// Package clamav is the reference artifact scanner (ADR-0018, DESIGN
// §7.6): an HTTP service that speaks the engine's scanner contract and
// has clamd scan each artifact. It fetches the artifact from the
// request's fetch_url and streams it to clamd over clamd's socket
// protocol (INSTREAM); ClamAV, GPL-2.0, runs as its own process.
//
// Failure behavior (ARCH-FAIL-1): anything that stops a scan (the fetch,
// clamd, an artifact over MaxBytes) answers HTTP 502 with the reason, so
// Airlock records an error and refuses the artifact (fail closed).
package clamav

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Options are a Server's settings and dependencies.
type Options struct {
	// Network and Address are where clamd listens: "tcp" and host:port,
	// or "unix" and a socket path.
	Network, Address string
	// Token, if set, is the bearer token scan requests must carry.
	Token string
	// MaxBytes is the largest artifact scanned; a larger one is an error.
	// Set clamd's StreamMaxLength at least as high.
	MaxBytes int64
	// Timeout bounds one scan, fetch included.
	Timeout time.Duration
	HTTP    *http.Client // fetches artifacts
	Log     *slog.Logger
}

// Server answers scan requests at /scan, and /healthz with clamd's PING.
type Server struct{ opts Options }

// New returns a Server.
func New(opts Options) *Server {
	if opts.HTTP == nil {
		opts.HTTP = &http.Client{Timeout: opts.Timeout}
	}
	return &Server{opts: opts}
}

// Request is the scanner contract's request (the fields used).
type Request struct {
	PURL     string `json:"purl"`
	Filename string `json:"filename"`
	FetchURL string `json:"fetch_url"`
}

// Answer is the contract's verdict.
type Answer struct {
	Allowed  bool      `json:"allowed"`
	Reason   string    `json:"reason,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

// Finding is one thing a scan found.
type Finding struct {
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/healthz":
		if err := s.ping(r.Context()); err != nil {
			http.Error(w, "clamd: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	case r.URL.Path == "/scan" && r.Method == http.MethodPost:
		s.scan(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) scan(w http.ResponseWriter, r *http.Request) {
	if s.opts.Token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.opts.Token)) != 1 {
		http.Error(w, "a bearer token is required", http.StatusUnauthorized)
		return
	}
	var req Request
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "want the engine's scan request", http.StatusBadRequest)
		return
	}
	u, err := url.Parse(req.FetchURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		http.Error(w, "fetch_url must be an http(s) URL", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.opts.Timeout)
	defer cancel()
	sig, err := s.scanURL(ctx, req.FetchURL)
	if err != nil {
		s.opts.Log.WarnContext(ctx, "scan failed", "purl", req.PURL, "error", err.Error())
		http.Error(w, "scan failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	a := Answer{Allowed: true}
	if sig != "" {
		a = Answer{Reason: sig + " FOUND", Findings: []Finding{{
			Severity: "critical", Title: sig, Description: "ClamAV signature " + sig + " matched " + cmpOr(req.Filename, req.PURL),
		}}}
	}
	s.opts.Log.InfoContext(ctx, "scanned", "purl", req.PURL, "allowed", a.Allowed, "signature", sig)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(a)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// scanURL fetches u and has clamd scan it, returning the signature found,
// or "" for a clean artifact.
func (s *Server) scanURL(ctx context.Context, u string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("fetch: %w", err)
	}
	resp, err := s.opts.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // Without the URL: it carries a signed token.
		}
		return "", fmt.Errorf("fetch the artifact: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch the artifact: HTTP %d", resp.StatusCode)
	}
	return s.instream(ctx, resp.Body)
}

// chunk is how much of an artifact one INSTREAM chunk carries.
const chunk = 64 << 10

// instream streams body to clamd (zINSTREAM: chunks prefixed with their
// length, then a zero length) and reads its answer.
func (s *Server) instream(ctx context.Context, body io.Reader) (string, error) {
	conn, err := s.dial(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "zINSTREAM\x00"); err != nil {
		return "", fmt.Errorf("clamd: %w", err)
	}
	buf := make([]byte, 4+chunk)
	var sent int64
	for {
		n, rerr := io.ReadFull(body, buf[4:])
		if n > 0 {
			if sent += int64(n); sent > s.opts.MaxBytes {
				return "", fmt.Errorf("the artifact is over %d bytes", s.opts.MaxBytes)
			}
			binary.BigEndian.PutUint32(buf[:4], uint32(n)) //nolint:gosec // G115: n is at most chunk.
			if _, err := conn.Write(buf[:4+n]); err != nil {
				return "", stopped(conn, err)
			}
		}
		if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
			break
		}
		if rerr != nil {
			return "", fmt.Errorf("read the artifact: %w", rerr)
		}
	}
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return "", stopped(conn, err)
	}
	reply, err := readReply(conn)
	if err != nil {
		return "", err
	}
	return ParseReply(reply)
}

// stopped is why clamd stopped reading a stream: its answer, such as
// "INSTREAM size limit exceeded. ERROR", if it gave one before it closed
// the connection, or the write error. The scan's deadline bounds the
// read.
func stopped(conn net.Conn, werr error) error {
	if reply, err := readReply(conn); err == nil && reply != "" {
		_, perr := ParseReply(reply)
		return perr
	}
	return fmt.Errorf("clamd: %w", werr)
}

func (s *Server) dial(ctx context.Context) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, s.opts.Network, s.opts.Address)
	if err != nil {
		return nil, fmt.Errorf("reach clamd: %w", err)
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	return conn, nil
}

// readReply reads one NUL-terminated clamd reply (at most 4 KiB).
func readReply(r io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString(0)
	if err != nil && line == "" {
		return "", fmt.Errorf("clamd did not answer: %w", err)
	}
	return strings.TrimRight(line, "\x00\n"), nil
}

// ParseReply reads clamd's answer to INSTREAM: "stream: OK" is clean,
// "stream: <signature> FOUND" is a signature, and anything else, such as
// "INSTREAM size limit exceeded. ERROR", is an error.
func ParseReply(reply string) (string, error) {
	rest, ok := strings.CutPrefix(reply, "stream: ")
	switch {
	case ok && rest == "OK":
		return "", nil
	case ok && strings.HasSuffix(rest, " FOUND") && len(rest) > len(" FOUND"):
		sig := strings.TrimSuffix(rest, " FOUND")
		if strings.ContainsAny(sig, "\x00\r\n") || len(sig) > 200 {
			return "", fmt.Errorf("clamd answered %q", clipReply(reply))
		}
		return sig, nil
	}
	return "", fmt.Errorf("clamd answered %q", clipReply(reply))
}

func clipReply(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// ping asks clamd for PONG.
func (s *Server) ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "zPING\x00"); err != nil {
		return fmt.Errorf("clamd: %w", err)
	}
	reply, err := readReply(conn)
	if err != nil {
		return err
	}
	if !bytes.Equal([]byte(reply), []byte("PONG")) {
		return fmt.Errorf("clamd answered %q to PING", clipReply(reply))
	}
	return nil
}
