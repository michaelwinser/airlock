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
