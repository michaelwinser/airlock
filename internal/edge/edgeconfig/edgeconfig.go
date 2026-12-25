// Package edgeconfig is airlock-edge's configuration: the typed struct,
// its defaults and its validation (ARCH-CFG-1, CODE-CFG-1). Every key is
// documented in docs/configuration.md (ARCH-CFG-3).
package edgeconfig

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/config"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// Config is airlock-edge's configuration.
type Config struct {
	// Listen is the address package clients connect to.
	Listen string `yaml:"listen"`
	// AdminListen serves /healthz, /readyz and /metrics. Keep it off the
	// network package clients use.
	AdminListen string `yaml:"admin_listen"`
	TLS         TLS    `yaml:"tls"`
	// TrustedProxies are the addresses (CIDRs) of reverse proxies in front
	// of the edge. A request from one is recorded with the client address
	// it forwarded (X-Forwarded-For); from anywhere else, with its peer's.
	// Empty means the edge is reached directly.
	TrustedProxies []string   `yaml:"trusted_proxies"`
	Engine         Engine     `yaml:"engine"`
	Identity       Identity   `yaml:"identity"`
	RequestLog     RequestLog `yaml:"request_log"`
	// ControlPlane is where usage events go. With no URL, the edge ships
	// nothing: requests are only in the request log.
	ControlPlane ControlPlane `yaml:"control_plane"`
	Spool        Spool        `yaml:"spool"`
	Snapshot     Snapshot     `yaml:"snapshot"`
	Admission    Admission    `yaml:"admission"`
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
	// ConfigPath is the file the engine starts with (its -config), which
	// the edge renders from policy and applies with the engine's CLI
	// (ADR-0015). Its directory is shared with the engine, private to
	// their account, and also holds the engine's control socket and the
	// secrets the edge shares with it.
	ConfigPath string `yaml:"config_path"`
	// ControlSocket is the engine's --control-socket.
	ControlSocket string `yaml:"control_socket"`
	// CLI is the engine's command-line program, shipped in the edge image.
	CLI string `yaml:"cli"`
	// BaseConfig is the operator's engine configuration (storage,
	// upstreams, credentials), which the rendered file starts from. It may
	// not set denylist, cooldown or scanning. Empty for none: the engine's
	// environment configures the rest.
	BaseConfig string `yaml:"base_config"`
}

// Admission is the listener the engine calls on every cache miss (its
// scanner contract).
type Admission struct {
	// Listen is the admission listener's address. Only the engine should
	// reach it.
	Listen string `yaml:"listen"`
	// URL is how the engine reaches it, registered as the engine's
	// scanner. The engine reads it only at start.
	URL string `yaml:"url"`
	// Timeout is how long the engine waits for a verdict.
	Timeout config.Duration `yaml:"timeout"`
	// Scanners are artifact scanners admission calls, once its own
	// decision admits a version, with the engine's request (DESIGN §7.6).
	// Any refusing, failing or timing out refuses the artifact. YAML only.
	Scanners []Scanner `yaml:"scanners"`
	// FetchBaseURL is how scanners reach the engine to fetch the artifact
	// (the engine's scanning.fetch_base_url); empty means engine.url. The
	// edge never serves the engine's /_internal routes.
	FetchBaseURL string `yaml:"fetch_base_url"`
}

// Scanner is a service that speaks the engine's scanner contract.
type Scanner struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
	// Token, if set, is sent as a bearer token.
	Token secret.String `yaml:"token"`
	// Timeout bounds one scan; empty means admission.timeout less 5s. It
	// must leave admission a second to answer.
	Timeout config.Duration `yaml:"timeout"`
	// Ecosystems it scans (cargo, gem, golang, npm, pypi); empty for all.
	Ecosystems []string `yaml:"ecosystems"`
}

// ScanTimeout is how long one scan by s may take.
func (a Admission) ScanTimeout(s Scanner) time.Duration {
	if s.Timeout > 0 {
		return s.Timeout.D()
	}
	return max(a.Timeout.D()-5*time.Second, a.Timeout.D()/2)
}

// FetchBase is the scanners' way to the engine.
func (c Config) FetchBase() string {
	if c.Admission.FetchBaseURL != "" {
		return c.Admission.FetchBaseURL
	}
	return c.Engine.URL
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
	// StaleAfter is how long after the control plane last answered a
	// poll the policy's fail mode applies to versions not yet cached.
	StaleAfter config.Duration `yaml:"stale_after"`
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
			ConfigPath:            "/run/engine/engine.yaml",
			ControlSocket:         "/run/engine/control.sock",
			CLI:                   "/usr/local/bin/proxy",
		},
		Admission: Admission{
			Listen:  "127.0.0.1:9091",
			URL:     "http://127.0.0.1:9091/_airlock/admission",
			Timeout: config.Duration(30 * time.Second),
		},
		RequestLog: RequestLog{Path: "-"},
		Spool:      Spool{Dir: "/var/lib/airlock/spool", MaxBytes: 1 << 30},
		Snapshot:   Snapshot{Path: "/var/lib/airlock/snapshot.json", Interval: config.Duration(10 * time.Second), StaleAfter: config.Duration(time.Minute)},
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
	if _, err := c.Proxies(); err != nil {
		bad("%v", err)
	}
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

// Proxies parses TrustedProxies.
func (c Config) Proxies() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range c.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			if a, aerr := netip.ParseAddr(s); aerr == nil { // A single address.
				p, err = a.Prefix(a.BitLen())
			}
		}
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: %q is not an address or CIDR", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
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
	if sa := time.Duration(c.Snapshot.StaleAfter); sa < time.Duration(c.Snapshot.Interval) {
		bad("snapshot.stale_after %s is shorter than snapshot.interval", sa)
	}
	c.validatePolicy(bad)
}

// validatePolicy checks what enforcing policy needs: with a control plane,
// the edge renders the engine's file and answers admission.
func (c Config) validatePolicy(bad reporter) {
	e, a := c.Engine, c.Admission
	if e.ConfigPath == "" || e.ControlSocket == "" || e.CLI == "" {
		bad("engine.config_path, engine.control_socket and engine.cli are required with control_plane.url: the edge enforces policy through them")
	}
	if _, _, err := net.SplitHostPort(a.Listen); err != nil {
		bad("admission.listen %q is not host:port", a.Listen)
	}
	if u, err := url.Parse(a.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		bad("admission.url %q must be an http(s) URL", a.URL)
	}
	if t := time.Duration(a.Timeout); t < time.Second || t > 5*time.Minute {
		bad("admission.timeout %s is out of range (1s to 5m)", t)
	}
	if a.FetchBaseURL != "" {
		if u, err := url.Parse(a.FetchBaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			bad("admission.fetch_base_url %q must be an http(s) URL", a.FetchBaseURL)
		}
	}
	a.validateScanners(bad)
}

func (a Admission) validateScanners(bad reporter) {
	seen := map[string]bool{}
	for i, sc := range a.Scanners {
		at := fmt.Sprintf("admission.scanners[%d]", i)
		if !scannerName.MatchString(sc.Name) || sc.Name == "airlock" {
			bad("%s.name %q is not lower-case letters, digits and hyphens (and not airlock)", at, sc.Name)
		}
		if seen[sc.Name] {
			bad("%s.name %q is used twice", at, sc.Name)
		}
		seen[sc.Name] = true
		if u, err := url.Parse(sc.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			bad("%s.url must be an http(s) URL without credentials (use token)", at)
		}
		if t := a.ScanTimeout(sc); t <= 0 || t > a.Timeout.D()-time.Second {
			bad("%s.timeout %s must be positive and at least 1s under admission.timeout (%s)", at, t, a.Timeout.D())
		}
		if i := slices.IndexFunc(sc.Ecosystems, func(e string) bool { return !slices.Contains(scanEcosystems, e) }); i >= 0 {
			bad("%s.ecosystems: %q is not one of %s", at, sc.Ecosystems[i], strings.Join(scanEcosystems, ", "))
		}
	}
}

var (
	scannerName    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	scanEcosystems = []string{"cargo", "gem", "golang", "npm", "pypi"}
)

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
