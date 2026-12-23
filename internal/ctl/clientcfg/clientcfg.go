// Package clientcfg works out how to point a package manager at the Airlock
// edge and name a project (DESIGN §5.2). It is pure: callers write the
// files and print the variables it returns.
//
// Two forms are produced. Setup gives snippets for a person to add to a
// project or a workstation. CI gives environment variables plus a few
// generated files, for a CI job that should not touch the repository.
package clientcfg

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/michaelwinser/airlock/internal/shared/identity"
)

// Ecosystem is a package ecosystem, named by its edge path prefix.
type Ecosystem string

// The day-one ecosystems, in the order output lists them.
const (
	NPM   Ecosystem = "npm"
	PyPI  Ecosystem = "pypi"
	Go    Ecosystem = "go"
	Cargo Ecosystem = "cargo"
	Gem   Ecosystem = "gem"
)

// All lists every supported ecosystem.
var All = []Ecosystem{NPM, PyPI, Go, Cargo, Gem}

// aliases accepts the names the edge and the engine use, too: refusal
// messages say "airlockctl setup golang".
var aliases = map[string]Ecosystem{
	"npm": NPM, "pypi": PyPI, "pip": PyPI, "python": PyPI,
	"go": Go, "golang": Go, "cargo": Cargo, "rust": Cargo, "crates": Cargo,
	"gem": Gem, "rubygems": Gem, "bundler": Gem,
}

// ErrUnknownEcosystem is wrapped by ParseEcosystem errors.
var ErrUnknownEcosystem = errors.New("unknown ecosystem")

// ParseEcosystem accepts an ecosystem name or alias, case-insensitively.
func ParseEcosystem(s string) (Ecosystem, error) {
	if e, ok := aliases[strings.ToLower(strings.TrimSpace(s))]; ok {
		return e, nil
	}
	return "", fmt.Errorf("%w %q: use one of npm, pypi, go, cargo, gem", ErrUnknownEcosystem, s)
}

// ErrInvalidURL is wrapped by ParseURL errors.
var ErrInvalidURL = errors.New("invalid Airlock URL")

// ParseURL validates the edge's base URL, such as https://airlock.example.
// It must be HTTPS: Go sends credentials only over HTTPS, and identities
// travel as credentials. A trailing slash is removed.
func ParseURL(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	switch {
	case u.Scheme != "https":
		return nil, fmt.Errorf("%w %q: must start with https:// (package clients send credentials only over TLS)", ErrInvalidURL, s)
	case u.Host == "" || u.Hostname() == "":
		return nil, fmt.Errorf("%w %q: no host", ErrInvalidURL, s)
	case u.User != nil:
		return nil, fmt.Errorf("%w: must not contain credentials; name the project with --project", ErrInvalidURL)
	case u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return nil, fmt.Errorf("%w %q: must be a plain base URL", ErrInvalidURL, s)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

// Target is where clients go and who they say they are.
type Target struct {
	URL *url.URL // from ParseURL
	// Identity is the project and optional build to assert. A zero Identity
	// configures the URLs without credentials, for an edge that admits
	// anonymous requests (identity.allow_anonymous).
	Identity identity.Identity
	// CAFile, if set, is a CA certificate bundle clients should trust, such
	// as the development stack's. Most deployments leave it empty.
	CAFile string
}

func (t Target) anonymous() bool { return t.Identity.Project == "" }

// base returns the edge URL for an ecosystem, with a trailing slash when
// slash is true.
func (t Target) base(e Ecosystem, slash bool) string {
	u := *t.URL
	u.Path = path.Join("/", t.URL.Path, string(e))
	if slash {
		u.Path += "/"
	}
	return u.String()
}

// hostPath is the URL without its scheme: "airlock.example/npm/".
func (t Target) hostPath(e Ecosystem) string {
	return strings.TrimPrefix(t.base(e, true), "https://")
}

// userinfoName is the identity as a URL username. "/" in project paths
// must be escaped there; the edge decodes it (docs/ecosystems.md).
func (t Target) userinfoName() string {
	return url.User(t.Identity.String()).String()
}

// password is the placeholder password of DESIGN §5.2. Stage 1 ignores it;
// stage 2 (verified identity) puts a token here.
const password = "x"
