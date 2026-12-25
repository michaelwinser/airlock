// Package cpconfig is airlock-cp's configuration: the typed struct, its
// defaults and its validation (ARCH-CFG-1, CODE-CFG-1). Every key is
// documented in docs/configuration.md (ARCH-CFG-3).
package cpconfig

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/connectors"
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
	DTrack   DTrack   `yaml:"dtrack"`
	Storage  Storage  `yaml:"storage"`
}

// DTrack connects Dependency-Track (DESIGN §7.6): build SBOMs go to it,
// and its findings and analyses come back as source dtrack. Off while URL
// is empty.
type DTrack struct {
	URL secret.String `yaml:"url"`
	// APIKey is a Dependency-Track team's API key, with the BOM_UPLOAD,
	// PROJECT_CREATION_UPLOAD and VIEW_VULNERABILITY permissions.
	APIKey secret.String `yaml:"api_key"`
	// PullEvery is how often findings are read back.
	PullEvery config.Duration `yaml:"pull_every"`
	// UploadDelay is how long after a build says it finished its SBOM is
	// uploaded, so that what it fetched last has reached the ledger.
	UploadDelay config.Duration `yaml:"upload_delay"`
}

// Enabled reports whether Dependency-Track is configured.
func (d DTrack) Enabled() bool { return !d.URL.Empty() }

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
	// URL receives every event as a POST: the endpoint named "default".
	// Empty, there is no such endpoint. It is a secret because receivers
	// often put a token in it.
	URL secret.String `yaml:"url"`
	// Secret signs what URL is sent (Standard Webhooks: whsec_ and a
	// base64 key); empty sends it unsigned.
	Secret secret.String `yaml:"secret"`
	// Endpoints are further receivers (YAML only).
	Endpoints []WebhookEndpoint `yaml:"endpoints"`
}

// WebhookEndpoint is one receiver of webhooks.
type WebhookEndpoint struct {
	Name   string        `yaml:"name"`
	URL    secret.String `yaml:"url"`
	Secret secret.String `yaml:"secret"`
	// Events it wants: names such as waiver.expired, prefixes such as
	// finding.*, or *. Empty wants every event.
	Events []string `yaml:"events"`
}

// All lists every endpoint, webhooks.url first as "default".
func (w Webhooks) All() []WebhookEndpoint {
	var out []WebhookEndpoint
	if !w.URL.Empty() {
		out = append(out, WebhookEndpoint{Name: connectors.DefaultWebhook, URL: w.URL, Secret: w.Secret})
	}
	return append(out, w.Endpoints...)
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
// means forever, the default for every tier. From M9a a nonzero Hot has
// the archive sweep move older months to storage (internal/cp/ledger/
// archive); the other tiers are recorded but not yet pruned.
type Ledger struct {
	Hot     config.Duration `yaml:"hot"`     // raw usage_events
	Archive config.Duration `yaml:"archive"` // archived raw events
	Daily   config.Duration `yaml:"daily"`   // usage_daily
	Builds  config.Duration `yaml:"builds"`  // build_manifests
	Summary config.Duration `yaml:"summary"` // usage_summary
}

func (l Ledger) validate(storage Storage) []error {
	var errs []error
	for name, d := range l.tiers() {
		if d < 0 {
			errs = append(errs, fmt.Errorf("ledger.%s is negative (0 means forever)", name))
		}
	}
	if hot := time.Duration(l.Hot); hot > 0 && hot < minHot {
		errs = append(errs, fmt.Errorf("ledger.hot %s is too short: at least 30d, so events edges spooled through an outage are still taken (0 keeps everything)", hot))
	}
	if l.Hot > 0 && !storage.Enabled() {
		errs = append(errs, errors.New("ledger.hot needs storage.url: the archive sweep moves months older than ledger.hot there before dropping them"))
	}
	return errs
}

// minHot is the shortest ledger.hot.
const minHot = 30 * 24 * time.Hour

// tiers names each retention setting, for validation and reports.
func (l Ledger) tiers() map[string]config.Duration {
	return map[string]config.Duration{"hot": l.Hot, "archive": l.Archive, "daily": l.Daily, "builds": l.Builds, "summary": l.Summary}
}

// Storage is where exports and ledger archives are kept (ADR-0019), in
// the engine's storage.url forms. Off while URL is empty: exports and the
// archive sweep then say storage is not configured.
type Storage struct {
	// URL is file:///path or s3://bucket?… (endpoint=… for S3-compatible
	// stores). A secret: an S3-compatible URL can carry credentials.
	URL secret.String `yaml:"url"`
	// LinkTTL is how long a download link is valid.
	LinkTTL config.Duration `yaml:"link_ttl"`
}

// Enabled reports whether storage is configured.
func (s Storage) Enabled() bool { return !s.URL.Empty() }

func (s Storage) validate() []error {
	var errs []error
	if s.Enabled() {
		u, err := url.Parse(s.URL.Reveal())
		switch {
		case err != nil || (u.Scheme != "file" && u.Scheme != "s3"):
			errs = append(errs, errors.New("storage.url is not a file:///path or s3://bucket URL")) // Not shown: it may hold credentials.
		case u.Scheme == "file" && (u.Host != "" || !strings.HasPrefix(u.Path, "/")):
			errs = append(errs, errors.New("storage.url: a file URL needs an absolute path, as file:///var/lib/airlock/storage"))
		case u.Scheme == "s3" && u.Host == "":
			errs = append(errs, errors.New("storage.url: an s3 URL names its bucket, as s3://bucket"))
		}
	}
	if d := time.Duration(s.LinkTTL); d < time.Minute || d > 24*time.Hour {
		errs = append(errs, fmt.Errorf("storage.link_ttl %s is out of range (1m to 24h)", d))
	}
	return errs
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
	// AdminToken is a bearer token with every permission, for automation
	// and the CLI.
	AdminToken secret.String `yaml:"admin_token"`
	// UsersFile lists the people who may sign in, with bcrypt password
	// hashes and roles (ADR-0020); empty turns sign-in off.
	UsersFile string `yaml:"users_file"`
	// SessionTTL is how long a sign-in lasts.
	SessionTTL config.Duration `yaml:"session_ttl"`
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
		DTrack:  DTrack{PullEvery: config.Duration(time.Hour), UploadDelay: config.Duration(time.Minute)},
		Storage: Storage{LinkTTL: config.Duration(15 * time.Minute)},
		Auth:    Auth{SessionTTL: config.Duration(12 * time.Hour)},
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
	errs = append(errs, c.Ledger.validate(c.Storage)...)
	if c.Jobs.Workers < 1 || c.Jobs.Workers > 64 {
		bad("jobs.workers %d is out of range (1 to 64)", c.Jobs.Workers)
	}
	if d := time.Duration(c.Jobs.PollInterval); d < 100*time.Millisecond || d > time.Minute {
		bad("jobs.poll_interval %s is out of range (100ms to 1m)", d)
	}
	errs = append(errs, c.Vuln.validate()...)
	errs = append(errs, c.Webhooks.validate()...)
	errs = append(errs, c.Upstream.validate()...)
	errs = append(errs, c.DTrack.validate(c.Vuln.Enabled)...)
	errs = append(errs, c.Storage.validate()...)
	if d := c.Auth.SessionTTL.D(); d < 5*time.Minute || d > 30*24*time.Hour {
		bad("auth.session_ttl %s is out of range (5m to 30d)", d)
	}
	if n := len(c.Auth.AdminToken.Reveal()); n < minTokenLen {
		bad("auth.admin_token must be at least %d characters (it has %d)", minTokenLen, n)
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid control plane config: %w", errors.Join(errs...))
	}
	return nil
}

var (
	endpointName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	eventPattern = regexp.MustCompile(`^(\*|[a-z]+\.(\*|[a-z]+))$`)
)

func (w Webhooks) validate() []error {
	var errs []error
	if w.URL.Empty() && !w.Secret.Empty() {
		errs = append(errs, errors.New("webhooks.secret is set without webhooks.url"))
	}
	seen := map[string]bool{}
	for i, e := range w.All() {
		at := fmt.Sprintf("webhooks.endpoints[%d]", i)
		if !w.URL.Empty() {
			at = fmt.Sprintf("webhooks.endpoints[%d]", i-1)
			if i == 0 {
				at = "webhooks"
			}
		}
		if seen[e.Name] {
			errs = append(errs, fmt.Errorf("%s.name %q is used twice (webhooks.url is %q)", at, e.Name, connectors.DefaultWebhook))
		}
		seen[e.Name] = true
		errs = append(errs, e.validate(at)...)
	}
	return errs
}

func (e WebhookEndpoint) validate(at string) []error {
	var errs []error
	if !endpointName.MatchString(e.Name) {
		errs = append(errs, fmt.Errorf("%s.name %q is not lower-case letters, digits and hyphens", at, e.Name))
	}
	if p, err := url.Parse(e.URL.Reveal()); err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		errs = append(errs, fmt.Errorf("%s.url is not an http or https URL", at)) // Not shown: it may hold a token.
	}
	if !e.Secret.Empty() {
		if _, err := connectors.ParseWebhookSecret(e.Secret.Reveal()); err != nil {
			errs = append(errs, fmt.Errorf("%s.secret %w", at, err))
		}
	}
	for _, ev := range e.Events {
		if !eventPattern.MatchString(ev) {
			errs = append(errs, fmt.Errorf("%s.events: %q is not an event type, a prefix such as finding.*, or *", at, ev))
		}
	}
	return errs
}

func (d DTrack) validate(vuln bool) []error {
	if !d.Enabled() {
		if !d.APIKey.Empty() {
			return []error{errors.New("dtrack.api_key is set without dtrack.url")}
		}
		return nil
	}
	var errs []error
	if p, err := url.Parse(d.URL.Reveal()); err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		errs = append(errs, errors.New("dtrack.url is not an http or https URL")) // Not shown: it may hold credentials.
	}
	if d.APIKey.Empty() {
		errs = append(errs, errors.New("dtrack.api_key is required with dtrack.url"))
	}
	if !vuln {
		errs = append(errs, errors.New("dtrack needs vuln.enabled: its findings are vulnerability findings"))
	}
	if p := time.Duration(d.PullEvery); p < 10*time.Second || p > 7*24*time.Hour {
		errs = append(errs, fmt.Errorf("dtrack.pull_every %s is out of range (10s to 7d)", p))
	}
	if u := time.Duration(d.UploadDelay); u < 0 || u > time.Hour {
		errs = append(errs, fmt.Errorf("dtrack.upload_delay %s is out of range (0 to 1h)", u))
	}
	return errs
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
