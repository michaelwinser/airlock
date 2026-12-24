// Package cpconfig is airlock-cp's configuration: the typed struct, its
// defaults and its validation (ARCH-CFG-1, CODE-CFG-1). Every key is
// documented in docs/configuration.md (ARCH-CFG-3).
package cpconfig

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/shared/config"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// Config is airlock-cp's configuration.
type Config struct {
	// Listen serves the API (/v1), /healthz, /readyz and /metrics.
	Listen   string   `yaml:"listen"`
	TLS      TLS      `yaml:"tls"`
	Database Database `yaml:"database"`
	Auth     Auth     `yaml:"auth"`
	Ledger   Ledger   `yaml:"ledger"`
	Snapshot Snapshot `yaml:"snapshot"`
	Jobs     Jobs     `yaml:"jobs"`
	Vuln     Vuln     `yaml:"vuln"`
	Webhooks Webhooks `yaml:"webhooks"`
	Upstream Upstream `yaml:"upstream"`
}

// Upstream configures reading release data from registries (DESIGN §7.5,
// ADR-0017): publish times, and new releases for policy to decide ahead
// of use.
type Upstream struct {
	// Enabled reads release data. Off, version.published is always
	// unknown and new releases are decided when first fetched.
	Enabled bool `yaml:"enabled"`
	// Source is registries (each registry's API, at Registries) or
	// ecosystems (ecosyste.ms).
	Source string `yaml:"source"`
	// PollEvery is how often each package's releases are read.
	PollEvery config.Duration `yaml:"poll_every"`
	// Window: packages served within it are read, and releases published
	// within it are put in the catalog.
	Window config.Duration `yaml:"window"`
	// Registries are base URLs, for source registries; empty means the
	// public registry.
	Registries Registries `yaml:"registries"`
}

// Upstream sources.
const (
	SourceRegistries = "registries"
	SourceEcosystems = "ecosystems"
)

// Registries are registry API base URLs, by ecosystem.
type Registries struct {
	NPM   string `yaml:"npm"`   // default https://registry.npmjs.org
	PyPI  string `yaml:"pypi"`  // default https://pypi.org
	Cargo string `yaml:"cargo"` // default https://crates.io
	Gem   string `yaml:"gem"`   // default https://rubygems.org
	Go    string `yaml:"go"`    // default https://proxy.golang.org
}

// registry is one Registries field: its key, package URL type and URL.
type registry struct{ key, typ, url string }

func (r Registries) list() []registry {
	return []registry{{"npm", "npm", r.NPM}, {"pypi", "pypi", r.PyPI}, {"cargo", "cargo", r.Cargo}, {"gem", "gem", r.Gem}, {"go", "golang", r.Go}}
}

// ByType returns the base URLs set, by package URL type.
func (r Registries) ByType() map[string]string {
	out := map[string]string{}
	for _, x := range r.list() {
		if x.url != "" {
			out[x.typ] = x.url
		}
	}
	return out
}

// Webhooks configures outbound webhooks (docs/webhooks.md).
type Webhooks struct {
	// URL receives every event as a POST; empty sends none. It is a
	// secret because receivers often put a token in it.
	URL secret.String `yaml:"url"`
}

// Vuln configures vulnerability data (DESIGN §6.8).
type Vuln struct {
	// Enabled syncs advisories from OSV. Off, nothing is fetched and no
	// findings are made.
	Enabled bool `yaml:"enabled"`
	// OSVURL is the base URL of OSV's data export.
	OSVURL string `yaml:"osv_url"`
	// Ecosystems are the OSV ecosystems to sync, by OSV's names.
	Ecosystems []string `yaml:"ecosystems"`
	// SyncInterval is how often to read what changed.
	SyncInterval config.Duration `yaml:"sync_interval"`
}

// osvEcosystems returns the OSV names of the day-one ecosystems.
func osvEcosystems() []string {
	out := make([]string, len(vuln.Ecosystems))
	for i, e := range vuln.Ecosystems {
		out[i] = e.OSV
	}
	return out
}

// Jobs configures the background job workers (DESIGN §4.3).
type Jobs struct {
	// Workers is how many jobs this replica runs at once.
	Workers int `yaml:"workers"`
	// PollInterval is how often idle workers and the scheduler look for work.
	PollInterval config.Duration `yaml:"poll_interval"`
}

// Snapshot configures the snapshot edges pull (DESIGN §8.2).
type Snapshot struct {
	// SigningKeyFile is the ed25519 private key (PEM, PKCS #8) that signs
	// snapshots. It never leaves the control plane; edges are configured
	// with its public half.
	SigningKeyFile string `yaml:"signing_key_file"`
}

// Ledger is how long each ledger tier keeps data (DESIGN §9.1). Zero
// means forever. In M2 every tier defaults to forever and nothing is
// pruned: ROADMAP M2 keeps everything in hot storage until the archive
// ships (M9), which moves data out of hot storage rather than deleting it.
type Ledger struct {
	Hot     config.Duration `yaml:"hot"`     // raw usage_events
	Archive config.Duration `yaml:"archive"` // archived raw events
	Daily   config.Duration `yaml:"daily"`   // usage_daily
	Builds  config.Duration `yaml:"builds"`  // build_manifests
	Summary config.Duration `yaml:"summary"` // usage_summary
}

// tiers names each retention setting, for validation and reports.
func (l Ledger) tiers() map[string]config.Duration {
	return map[string]config.Duration{"hot": l.Hot, "archive": l.Archive, "daily": l.Daily, "builds": l.Builds, "summary": l.Summary}
}

// TLS is the certificate the API serves. Plain HTTP must be chosen
// explicitly, for a control plane behind a TLS-terminating ingress
// (DESIGN §10: TLS everywhere outside loopback).
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	Disabled bool   `yaml:"disabled"`
}

// Database is the control plane's PostgreSQL database.
type Database struct {
	// URL is a PostgreSQL connection URL. It usually holds a password.
	URL secret.String `yaml:"url"`
	// MaxConns caps the connection pool; 0 means pgx's default.
	MaxConns int64 `yaml:"max_conns"`
}

// Auth is how API callers authenticate.
type Auth struct {
	// AdminToken is a bearer token with every permission. It is the only
	// API credential until roles and tokens arrive (DESIGN §10).
	AdminToken secret.String `yaml:"admin_token"`
}

// minTokenLen keeps admin tokens out of guessing range: 32 characters of
// any reasonable alphabet is well over 128 bits.
const minTokenLen = 32

// Default returns the defaults. There is no default database URL or admin
// token: both must be configured.
func Default() Config {
	return Config{
		Listen: ":8444", Jobs: Jobs{Workers: 2, PollInterval: config.Duration(time.Second)},
		Vuln: Vuln{
			Enabled: true, OSVURL: "https://osv-vulnerabilities.storage.googleapis.com",
			Ecosystems: osvEcosystems(), SyncInterval: config.Duration(15 * time.Minute),
		},
		Upstream: Upstream{
			Enabled: true, Source: SourceRegistries,
			PollEvery: config.Duration(time.Hour), Window: config.Duration(30 * 24 * time.Hour),
		},
	}
}

// Load reads the defaults, then the file at path (if any), then the
// environment, and validates the result.
func Load(path string, lookup func(string) (string, bool)) (Config, error) {
	c := Default()
	if err := config.Load(path, &c, lookup); err != nil {
		return Config{}, fmt.Errorf("load control plane config: %w", err)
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
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		bad("listen %q is not host:port", c.Listen)
	}
	switch {
	case c.TLS.Disabled && (c.TLS.CertFile != "" || c.TLS.KeyFile != ""):
		bad("tls.disabled is set together with tls.cert_file or tls.key_file")
	case !c.TLS.Disabled && (c.TLS.CertFile == "" || c.TLS.KeyFile == ""):
		bad("tls.cert_file and tls.key_file are required (or set tls.disabled behind a TLS-terminating proxy)")
	}
	if c.Database.URL.Empty() {
		bad("database.url is required")
	}
	if c.Database.MaxConns < 0 || c.Database.MaxConns > 1000 {
		bad("database.max_conns %d is out of range (0 to 1000)", c.Database.MaxConns)
	}
	if c.Snapshot.SigningKeyFile == "" {
		bad("snapshot.signing_key_file is required (generate one with: openssl genpkey -algorithm ed25519 -out snapshot-signing.key)")
	}
	for name, d := range c.Ledger.tiers() {
		if d < 0 {
			bad("ledger.%s is negative (0 means forever)", name)
		}
	}
	if c.Jobs.Workers < 1 || c.Jobs.Workers > 64 {
		bad("jobs.workers %d is out of range (1 to 64)", c.Jobs.Workers)
	}
	if d := time.Duration(c.Jobs.PollInterval); d < 100*time.Millisecond || d > time.Minute {
		bad("jobs.poll_interval %s is out of range (100ms to 1m)", d)
	}
	errs = append(errs, c.Vuln.validate()...)
	errs = append(errs, c.Webhooks.validate()...)
	errs = append(errs, c.Upstream.validate()...)
	if n := len(c.Auth.AdminToken.Reveal()); n < minTokenLen {
		bad("auth.admin_token must be at least %d characters (it has %d)", minTokenLen, n)
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid control plane config: %w", errors.Join(errs...))
	}
	return nil
}

func (w Webhooks) validate() []error {
	u := w.URL.Reveal()
	if u == "" {
		return nil
	}
	if p, err := url.Parse(u); err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		return []error{errors.New("webhooks.url is not an http or https URL")} // Not shown: it may hold a token.
	}
	return nil
}

func (v Vuln) validate() []error {
	if !v.Enabled {
		return nil
	}
	var errs []error
	if u, err := url.Parse(v.OSVURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		errs = append(errs, fmt.Errorf("vuln.osv_url %q is not an http(s) URL", v.OSVURL))
	}
	if len(v.Ecosystems) == 0 {
		errs = append(errs, errors.New("vuln.ecosystems is empty (set vuln.enabled: false to sync nothing)"))
	}
	for _, e := range v.Ecosystems {
		if _, ok := vuln.EcosystemByOSV(e); !ok {
			errs = append(errs, fmt.Errorf("vuln.ecosystems: %q is not one of %v", e, osvEcosystems()))
		}
	}
	if d := time.Duration(v.SyncInterval); d < 5*time.Second || d > 24*time.Hour {
		errs = append(errs, fmt.Errorf("vuln.sync_interval %s is out of range (5s to 24h)", d))
	}
	return errs
}

func (u Upstream) validate() []error {
	if !u.Enabled {
		return nil
	}
	var errs []error
	if u.Source != SourceRegistries && u.Source != SourceEcosystems {
		errs = append(errs, fmt.Errorf("upstream.source %q is not registries or ecosystems", u.Source))
	}
	if d := time.Duration(u.PollEvery); d < time.Second || d > 7*24*time.Hour {
		errs = append(errs, fmt.Errorf("upstream.poll_every %s is out of range (1s to 7d)", d))
	}
	if d := time.Duration(u.Window); d < time.Hour || d > 365*24*time.Hour {
		errs = append(errs, fmt.Errorf("upstream.window %s is out of range (1h to 365d)", d))
	}
	for _, x := range u.Registries.list() {
		if x.url == "" {
			continue
		}
		if p, err := url.Parse(x.url); err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.User != nil {
			errs = append(errs, fmt.Errorf("upstream.registries.%s is not an http(s) URL without credentials", x.key))
		}
	}
	return errs
}
