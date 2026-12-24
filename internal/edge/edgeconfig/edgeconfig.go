// Package edgeconfig is airlock-edge's configuration: the typed struct,
// its defaults and its validation (ARCH-CFG-1, CODE-CFG-1). Every key is
// documented in docs/configuration.md (ARCH-CFG-3).
package edgeconfig

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/config"
)

// Config is airlock-edge's configuration.
type Config struct {
	// Listen is the address package clients connect to.
	Listen string `yaml:"listen"`
	// AdminListen serves /healthz, /readyz and /metrics. Keep it off the
	// network package clients use.
	AdminListen string     `yaml:"admin_listen"`
	TLS         TLS        `yaml:"tls"`
	Engine      Engine     `yaml:"engine"`
	Identity    Identity   `yaml:"identity"`
	RequestLog  RequestLog `yaml:"request_log"`
	// ControlPlane is where usage events go. With no URL, the edge ships
	// nothing: requests are only in the request log.
	ControlPlane ControlPlane `yaml:"control_plane"`
	Spool        Spool        `yaml:"spool"`
	Snapshot     Snapshot     `yaml:"snapshot"`
	// HelpURL is linked from every refusal a client sees.
	HelpURL string `yaml:"help_url"`
}

// TLS is the certificate the edge serves. Package clients need HTTPS (Go
// sends credentials over nothing else), so plain HTTP must be chosen
// explicitly, for an edge behind a TLS-terminating ingress.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	Disabled bool   `yaml:"disabled"`
}

// Engine is how the edge reaches the engine.
type Engine struct {
	URL string `yaml:"url"`
	// ResponseHeaderTimeout bounds the wait for the engine to start
	// answering. A cache miss waits for the engine's upstream fetch, so it
	// is generous; bodies then stream without a deadline.
	ResponseHeaderTimeout config.Duration `yaml:"response_header_timeout"`
	DialTimeout           config.Duration `yaml:"dial_timeout"`
	// AccessLog is the engine's JSON-lines access log
	// (PROXY_ACCESS_LOG_PATH), read to learn which requests were cache
	// hits. Empty means hits and misses are recorded as unknown.
	AccessLog string `yaml:"access_log"`
}

// ControlPlane is how the edge reaches airlock-cp.
type ControlPlane struct {
	URL string `yaml:"url"`
	// TokenFile holds the edge's token (airlockctl edge token --out).
	TokenFile string `yaml:"token_file"`
	// CAFile adds a CA to the system roots for the control plane's
	// certificate.
	CAFile string `yaml:"ca_file"`
	// SnapshotPublicKeyFile is the control plane's snapshot signing public
	// key (PEM). Snapshots it does not verify are refused.
	SnapshotPublicKeyFile string `yaml:"snapshot_public_key_file"`
}

// Snapshot is how the edge keeps the control plane's snapshot.
type Snapshot struct {
	// Path keeps the last good snapshot, so the edge starts with the
	// control plane down.
	Path string `yaml:"path"`
	// Interval is the time between polls. Settings reach the edge within
	// about this long.
	Interval config.Duration `yaml:"interval"`
}

// Spool is the edge's durable outbox for usage events.
type Spool struct {
	Dir      string `yaml:"dir"`
	MaxBytes int64  `yaml:"max_bytes"`
}

// Identity holds the asserted-identity options (DESIGN §5.1).
type Identity struct {
	// AllowAnonymous admits requests without an identity, recorded as
	// anonymous: a rollout switch only.
	AllowAnonymous bool `yaml:"allow_anonymous"`
}

// RequestLog is where request records go.
type RequestLog struct {
	// Path is a file to append JSON lines to, or "-" for standard output.
	Path string `yaml:"path"`
}

// Default returns the defaults: TLS on, anonymous off (ARCH-CFG-2).
func Default() Config {
	return Config{
		Listen:      ":8443",
		AdminListen: "127.0.0.1:9090",
		Engine: Engine{
			URL:                   "http://127.0.0.1:8080",
			ResponseHeaderTimeout: config.Duration(2 * time.Minute),
			DialTimeout:           config.Duration(5 * time.Second),
		},
		RequestLog: RequestLog{Path: "-"},
		Spool:      Spool{Dir: "/var/lib/airlock/spool", MaxBytes: 1 << 30},
		Snapshot:   Snapshot{Path: "/var/lib/airlock/snapshot.json", Interval: config.Duration(10 * time.Second)},
		HelpURL:    "https://github.com/michaelwinser/airlock/blob/main/docs/ecosystems.md",
	}
}

// Load reads the defaults, then the file at path (if any), then the
// environment, and validates the result.
func Load(path string, lookup func(string) (string, bool)) (Config, error) {
	c := Default()
	if err := config.Load(path, &c, lookup); err != nil {
		return Config{}, fmt.Errorf("load edge config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Validate reports every problem at once.
func (c Config) Validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	c.validateListeners(bad)
	c.validateTLS(bad)
	c.validateEngine(bad)
	c.validateControlPlane(bad)
	if c.RequestLog.Path == "" {
		bad(`request_log.path is empty (use "-" for standard output)`)
	}
	if u, err := url.Parse(c.HelpURL); err != nil || u.Scheme == "" || u.Host == "" {
		bad("help_url %q is not an absolute URL", c.HelpURL)
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid edge config: %w", errors.Join(errs...))
	}
	return nil
}

type reporter func(format string, args ...any)

func (c Config) validateListeners(bad reporter) {
	for name, addr := range map[string]string{"listen": c.Listen, "admin_listen": c.AdminListen} {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			bad("%s %q is not host:port", name, addr)
		}
	}
	if _, port, _ := net.SplitHostPort(c.Listen); c.Listen == c.AdminListen && port != "0" { // Port 0: each gets a free port.
		bad("listen and admin_listen must differ")
	}
}

func (c Config) validateTLS(bad reporter) {
	switch {
	case c.TLS.Disabled && (c.TLS.CertFile != "" || c.TLS.KeyFile != ""):
		bad("tls.disabled is set together with tls.cert_file or tls.key_file")
	case !c.TLS.Disabled && (c.TLS.CertFile == "" || c.TLS.KeyFile == ""):
		bad("tls.cert_file and tls.key_file are required (or set tls.disabled behind a TLS-terminating proxy)")
	}
}

func (c Config) validateEngine(bad reporter) {
	if u, err := url.Parse(c.Engine.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") {
		bad("engine.url %q must be an http(s) URL with no path", c.Engine.URL)
	}
	if c.Engine.ResponseHeaderTimeout <= 0 || c.Engine.DialTimeout <= 0 {
		bad("engine timeouts must be positive")
	}
}

// minSpool keeps the spool above one segment's worth of events.
const minSpool = 1 << 20

func (c Config) validateControlPlane(bad reporter) {
	cp := c.ControlPlane
	if cp.URL == "" {
		if cp.TokenFile != "" || cp.CAFile != "" || cp.SnapshotPublicKeyFile != "" {
			bad("control_plane.token_file, ca_file or snapshot_public_key_file is set without control_plane.url")
		}
		return
	}
	u, err := url.Parse(cp.URL)
	switch {
	case err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil:
		bad("control_plane.url %q must be an https URL with no path or credentials", cp.URL)
	case u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())):
		bad("control_plane.url %q must use https (http only to loopback): the edge token crosses it", cp.URL)
	}
	if cp.TokenFile == "" {
		bad("control_plane.token_file is required with control_plane.url (airlockctl edge token --out)")
	}
	if cp.SnapshotPublicKeyFile == "" {
		bad("control_plane.snapshot_public_key_file is required with control_plane.url: the control plane's snapshot signing public key")
	}
	if c.Snapshot.Path == "" {
		bad("snapshot.path is empty")
	}
	if iv := time.Duration(c.Snapshot.Interval); iv < time.Second || iv > 5*time.Minute {
		bad("snapshot.interval %s is out of range (1s to 5m)", iv)
	}
	if c.Spool.Dir == "" {
		bad("spool.dir is empty")
	}
	if c.Spool.MaxBytes < minSpool {
		bad("spool.max_bytes %d is below %d", c.Spool.MaxBytes, minSpool)
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
