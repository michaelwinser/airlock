package clamav

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Eicar is the EICAR antivirus test file, which every scanner reports and
// which is harmless.
const Eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// fakeClamd speaks clamd's PING and INSTREAM, finding EICAR, with a
// stream limit as clamd's StreamMaxLength.
func fakeClamd(t *testing.T, limit int) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveClamd(c, limit)
		}
	}()
	return l.Addr().String()
}

func serveClamd(c net.Conn, limit int) {
	defer func() { _ = c.Close() }()
	cmd := make([]byte, 0, 16)
	b := make([]byte, 1)
	for {
		if _, err := c.Read(b); err != nil {
			return
		}
		if b[0] == 0 {
			break
		}
		cmd = append(cmd, b[0])
	}
	switch string(cmd) {
	case "zPING":
		_, _ = io.WriteString(c, "PONG\x00")
		return
	case "zINSTREAM":
	default:
		_, _ = io.WriteString(c, "UNKNOWN COMMAND\x00")
		return
	}
	var data bytes.Buffer
	for {
		var n uint32
		if err := binary.Read(c, binary.BigEndian, &n); err != nil {
			return
		}
		if n == 0 {
			break
		}
		if data.Len()+int(n) > limit {
			_, _ = io.WriteString(c, "INSTREAM size limit exceeded. ERROR\x00")
			return
		}
		if _, err := io.CopyN(&data, c, int64(n)); err != nil {
			return
		}
	}
	if bytes.Contains(data.Bytes(), []byte(Eicar)) {
		_, _ = io.WriteString(c, "stream: Eicar-Test-Signature FOUND\x00")
		return
	}
	_, _ = io.WriteString(c, "stream: OK\x00")
}

func artifacts(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/eicar.tgz":
			_, _ = io.WriteString(w, "prefix "+Eicar+" suffix")
		case "/clean.tgz":
			_, _ = w.Write(bytes.Repeat([]byte("clean "), 50_000)) // Several chunks.
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func scan(t *testing.T, s *Server, token, fetchURL string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"purl": "pkg:npm/x@1.0.0", "filename": "x-1.0.0.tgz", "fetch_url": fetchURL, "size": 1})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/scan", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

func server(addr string, maxBytes int64) *Server {
	return New(Options{
		Network: "tcp", Address: addr, Token: "s3cr3t", MaxBytes: maxBytes, Timeout: 5 * time.Second,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func TestScan(t *testing.T) {
	t.Parallel()
	files := artifacts(t)
	s := server(fakeClamd(t, 1<<20), 1<<20)
	code, body := scan(t, s, "s3cr3t", files.URL+"/eicar.tgz")
	var a Answer
	if err := json.Unmarshal([]byte(body), &a); code != 200 || err != nil || a.Allowed || a.Reason != "Eicar-Test-Signature FOUND" ||
		len(a.Findings) != 1 || a.Findings[0].Title != "Eicar-Test-Signature" || a.Findings[0].Severity != "critical" {
		t.Errorf("EICAR: %d %s", code, body)
	}
	if code, body := scan(t, s, "s3cr3t", files.URL+"/clean.tgz"); code != 200 || strings.TrimSpace(body) != `{"allowed":true}` {
		t.Errorf("clean: %d %s", code, body)
	}
	if code, _ := scan(t, s, "", files.URL+"/clean.tgz"); code != http.StatusUnauthorized {
		t.Errorf("without the token: %d", code)
	}
	if code, body := scan(t, s, "s3cr3t", "file:///etc/passwd"); code != http.StatusBadRequest {
		t.Errorf("a file URL: %d %s", code, body)
	}
}

// TestScanFails: what stops a scan answers 502, so Airlock refuses the
// artifact, and the reason does not carry the fetch URL's token.
func TestScanFails(t *testing.T) {
	t.Parallel()
	files := artifacts(t)
	for name, tc := range map[string]struct {
		s    *Server
		url  string
		want string
	}{
		"not served":    {server(fakeClamd(t, 1<<20), 1<<20), files.URL + "/gone.tgz?sig=tok3n", "HTTP 404"},
		"unreachable":   {server(fakeClamd(t, 1<<20), 1<<20), "http://127.0.0.1:1/x.tgz?sig=tok3n", "fetch the artifact"},
		"clamd down":    {server("127.0.0.1:1", 1<<20), files.URL + "/clean.tgz", "reach clamd"},
		"over MaxBytes": {server(fakeClamd(t, 1<<20), 1000), files.URL + "/clean.tgz", "over 1000 bytes"},
		"clamd's limit": {server(fakeClamd(t, 1000), 1<<20), files.URL + "/clean.tgz", "size limit exceeded"},
	} {
		code, body := scan(t, tc.s, "s3cr3t", tc.url)
		if code != http.StatusBadGateway || !strings.Contains(body, tc.want) || strings.Contains(body, "tok3n") {
			t.Errorf("%s: %d %q, want 502 with %q", name, code, body, tc.want)
		}
	}
}

func TestHealthz(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]int{fakeClamd(t, 1): 200, "127.0.0.1:1": http.StatusServiceUnavailable} {
		w := httptest.NewRecorder()
		server(addr, 1).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
		if w.Code != want {
			t.Errorf("healthz with clamd at %s: %d, want %d", addr, w.Code, want)
		}
	}
}

func TestParseReply(t *testing.T) {
	t.Parallel()
	for reply, want := range map[string]string{"stream: OK": "", "stream: Win.Test.EICAR_HDB-1 FOUND": "Win.Test.EICAR_HDB-1"} {
		if got, err := ParseReply(reply); err != nil || got != want {
			t.Errorf("ParseReply(%q) = %q, %v", reply, got, err)
		}
	}
	for _, reply := range []string{"", "stream: FOUND", "stream:  FOUND", "INSTREAM size limit exceeded. ERROR", "stream: x ERROR", "OK"} {
		if got, err := ParseReply(reply); err == nil {
			t.Errorf("ParseReply(%q) = %q, want an error", reply, got)
		}
	}
}

func FuzzParseReply(f *testing.F) {
	for _, s := range []string{"stream: OK", "stream: Eicar-Test-Signature FOUND", "INSTREAM size limit exceeded. ERROR", "stream: \x00 FOUND"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, reply string) {
		sig, err := ParseReply(reply)
		if err == nil && (strings.ContainsAny(sig, "\x00\r\n") || len(sig) > 200) {
			t.Errorf("ParseReply(%q) = %q: not a usable signature", reply, sig)
		}
		if err == nil && sig == "" && reply != "stream: OK" {
			t.Errorf("ParseReply(%q) is clean", reply)
		}
	})
}

func TestConfigFrom(t *testing.T) {
	t.Parallel()
	env := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	c, err := ConfigFrom(env(nil))
	if err != nil || c.Listen != ":8080" || c.MaxBytes != 100<<20 || c.Timeout != 20*time.Second {
		t.Errorf("defaults %+v %v", c, err)
	}
	if n, a, _ := c.clamd(); n != "tcp" || a != "127.0.0.1:3310" {
		t.Errorf("default clamd %s %s", n, a)
	}
	c, err = ConfigFrom(env(map[string]string{"AIRLOCK_CLAMAV_CLAMD": "unix:///run/clamd.sock"}))
	if n, a, _ := c.clamd(); err != nil || n != "unix" || a != "/run/clamd.sock" {
		t.Errorf("unix %s %s %v", n, a, err)
	}
	_, err = ConfigFrom(env(map[string]string{"AIRLOCK_CLAMAV_CLAMD": "clamd:3310", "AIRLOCK_CLAMAV_MAX_BYTES": "-1", "AIRLOCK_CLAMAV_TIMEOUT": "x"}))
	for _, want := range []string{"AIRLOCK_CLAMAV_CLAMD", "AIRLOCK_CLAMAV_MAX_BYTES", "AIRLOCK_CLAMAV_TIMEOUT"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %s in %v", want, err)
		}
	}
}
