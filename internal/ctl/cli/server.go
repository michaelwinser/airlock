package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

// requestTimeout bounds every call to the control plane (CODE-CTX-2).
const requestTimeout = 30 * time.Second

// serverFlags are the flags every control-plane command shares, each with
// an environment fallback (docs/configuration.md).
type serverFlags struct {
	server, token, caFile string
}

func (f *serverFlags) register(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.server, "server", "", "the control plane's URL, such as https://airlock-cp.example (default $AIRLOCK_SERVER)")
	fl.StringVar(&f.token, "token", "", "an API token (default $AIRLOCK_TOKEN; prefer the variable, which stays out of shell history)")
	fl.StringVar(&f.caFile, "ca-file", "", "a CA certificate file to trust, such as the dev stack's (default $AIRLOCK_CA_FILE)")
}

// apiClient is a client of one control plane.
type apiClient struct {
	*gen.ClientWithResponses
	server string
	// transport carries the client's TLS settings, for downloads, which
	// send no token: their links are credentials themselves.
	transport http.RoundTripper
}

func (f *serverFlags) client(env Env) (*apiClient, error) {
	pick := func(flag, name string) string {
		if flag != "" {
			return flag
		}
		return env.get(name)
	}
	raw := pick(f.server, "AIRLOCK_SERVER")
	if raw == "" {
		return nil, usagef("no control plane: pass --server or set AIRLOCK_SERVER, for example https://localhost:8444")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, usagef("--server %q: want a URL such as https://airlock-cp.example, with no path or credentials", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return nil, usagef("--server %q: use https (plain http only to a loopback address)", raw)
	}
	token := pick(f.token, "AIRLOCK_TOKEN")
	if token == "" {
		return nil, usagef("no API token: set AIRLOCK_TOKEN (or pass --token)")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca := pick(f.caFile, "AIRLOCK_CA_FILE"); ca != "" {
		if tlsCfg.RootCAs, err = certPool(ca); err != nil {
			return nil, err
		}
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsCfg}
	hc := &http.Client{Timeout: requestTimeout, Transport: tr}
	server := strings.TrimSuffix(u.String(), "/")
	c, err := gen.NewClientWithResponses(server, gen.WithHTTPClient(hc),
		gen.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer "+token)
			return nil
		}))
	if err != nil {
		return nil, fmt.Errorf("api client: %w", err)
	}
	return &apiClient{ClientWithResponses: c, server: server, transport: tr}, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// certPool is the system roots plus the certificates in path.
func certPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) //nolint:gosec // G304: the user names the CA file.
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("CA file %s holds no PEM certificates", path)
	}
	return pool, nil
}

// errNoBody is a successful status with no JSON body, which no endpoint
// returns.
var errNoBody = errors.New("the control plane sent an empty response")

// apiError turns a non-success response into an error that says what the
// control plane said: the problem's title and detail (ARCH-API-7).
func apiError(server string, status int, body []byte) error {
	var p gen.Problem
	if json.Unmarshal(body, &p) == nil && p.Title != "" {
		msg := p.Title
		if p.Detail != nil && *p.Detail != "" {
			msg += ": " + *p.Detail
		}
		if p.Errors != nil {
			for _, e := range *p.Errors {
				msg += "\n  - " + e
			}
		}
		if status == http.StatusUnauthorized {
			msg += "; check AIRLOCK_TOKEN or --token"
		}
		return fmt.Errorf("%s: %s (HTTP %d)", server, msg, status)
	}
	return fmt.Errorf("%s: unexpected HTTP %d", server, status)
}

// callError says the control plane could not be reached.
func callError(server string, err error) error {
	return fmt.Errorf("cannot reach the control plane at %s: %w", server, err)
}
