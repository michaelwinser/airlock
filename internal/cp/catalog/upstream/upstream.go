// Package upstream reads what registries have released (ADR-0017, DESIGN
// §7.5): catalog.Upstream from each registry's own API (Registries, the
// default) or from ecosyste.ms (Ecosystems, opt-in), and the job that
// records publish times and new releases in the catalog (Poller).
package upstream

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/git-pkgs/enrichment"
	"github.com/git-pkgs/purl"
	"github.com/git-pkgs/registries"
	_ "github.com/git-pkgs/registries/all" // Registers the registries; Registries uses five.

	"github.com/michaelwinser/airlock/internal/cp/catalog"
)

// defaults are the package URL types read, with each registry's
// default base URL.
var defaults = map[string]string{
	"npm":    "https://registry.npmjs.org",
	"pypi":   "https://pypi.org",
	"cargo":  "https://crates.io",
	"gem":    "https://rubygems.org",
	"golang": "https://proxy.golang.org",
}

// Types are the package URL types upstream reads.
func Types() []string { return slices.Sorted(maps.Keys(defaults)) }

// ErrUnsupported is returned for a package of a type upstream does not
// read.
var ErrUnsupported = errors.New("upstream: unsupported package type")

// ErrNotFound is returned when the registry has no such package, as for
// a private package served from elsewhere.
var ErrNotFound = errors.New("upstream: the registry has no such package")

// registriesSource reads each registry's API.
type registriesSource struct {
	regs map[string]registries.Registry
}

// Registries returns a catalog.Upstream that asks each registry's API,
// at the base URLs in urls (by package URL type) or the defaults. The
// base URLs are the operator's, and package URLs come from the catalog,
// so requests go only where configured.
func Registries(urls map[string]string, c *registries.Client) (catalog.Upstream, error) {
	if c == nil {
		c = registries.DefaultClient()
	}
	s := registriesSource{regs: map[string]registries.Registry{}}
	for typ, def := range defaults {
		base := def
		if u := urls[typ]; u != "" {
			base = u
		}
		r, err := registries.New(typ, base, c)
		if err != nil {
			return nil, fmt.Errorf("upstream %s: %w", typ, err)
		}
		s.regs[typ] = r
	}
	return s, nil
}

func (s registriesSource) Releases(ctx context.Context, pkg string) ([]catalog.Release, error) {
	p, err := purl.Parse(pkg)
	if err != nil {
		return nil, fmt.Errorf("upstream: %q: %w", pkg, err)
	}
	r, ok := s.regs[p.Type]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, p.Type)
	}
	vs, err := r.FetchVersions(ctx, p.FullName())
	if errors.Is(err, registries.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, pkg)
	}
	if err != nil {
		return nil, fmt.Errorf("upstream: releases of %s: %w", pkg, err)
	}
	out := make([]catalog.Release, 0, len(vs))
	for _, v := range vs {
		out = append(out, catalog.Release{Version: v.Number, PublishedAt: v.PublishedAt.UTC(), License: v.Licenses})
	}
	return out, nil
}

// ecosystemsSource reads ecosyste.ms.
type ecosystemsSource struct {
	c *enrichment.EcosystemsClient
}

// Ecosystems returns a catalog.Upstream that asks ecosyste.ms
// (upstream.source: ecosystems), a public service that indexes the
// registries.
func Ecosystems() (catalog.Upstream, error) {
	c, err := enrichment.NewEcosystemsClient()
	if err != nil {
		return nil, fmt.Errorf("upstream: ecosyste.ms client: %w", err)
	}
	return ecosystemsSource{c: c}, nil
}

func (s ecosystemsSource) Releases(ctx context.Context, pkg string) ([]catalog.Release, error) {
	p, err := purl.Parse(pkg)
	if err != nil {
		return nil, fmt.Errorf("upstream: %q: %w", pkg, err)
	}
	if _, ok := defaults[p.Type]; !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, p.Type)
	}
	vs, err := s.c.GetVersions(ctx, pkg)
	if err != nil {
		return nil, fmt.Errorf("upstream: releases of %s from ecosyste.ms: %w", pkg, err)
	}
	out := make([]catalog.Release, 0, len(vs))
	for _, v := range vs {
		out = append(out, catalog.Release{Version: v.Number, PublishedAt: v.PublishedAt.UTC(), License: v.License})
	}
	return out, nil
}
