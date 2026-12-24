package fixtureregistry

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"golang.org/x/mod/semver"
)

// Ecosystem names, as used in Package URLs.
const (
	NPM    = "npm"
	PyPI   = "pypi"
	Golang = "golang"
	Cargo  = "cargo"
	Gem    = "gem"
)

// Catalog lists the packages the registry serves.
type Catalog struct {
	Packages []Package
}

// Package is one package in one ecosystem.
type Package struct {
	Ecosystem string
	// Name is the package name as the ecosystem writes it. For Go it is the
	// module path.
	Name     string
	Versions []Version
	// Unseeded packages get no seed advisory in the OSV export.
	Unseeded bool
}

// Version is one published version.
type Version struct {
	// Version is the version string. Go versions carry their "v" prefix.
	Version string
	// Age is how long before the server's start time the version was
	// published.
	Age time.Duration
}

const day = 24 * time.Hour

// DefaultCatalog is the catalog the e2e suite installs from: one package per
// day-one ecosystem, with an old version and a version one day old (inside a
// typical cooldown window).
func DefaultCatalog() Catalog {
	two := func(eco, name, prefix string) Package {
		return Package{Ecosystem: eco, Name: name, Versions: []Version{
			{Version: prefix + "1.0.0", Age: 365 * day},
			{Version: prefix + "1.1.0", Age: day},
		}}
	}
	return Catalog{Packages: []Package{
		two(NPM, "airlock-fixture-hello", ""),
		two(PyPI, "airlock-fixture-hello", ""),
		two(Golang, "fixtures.airlock.test/hello", "v"),
		two(Cargo, "airlock-fixture-hello", ""),
		two(Gem, "airlock-fixture-hello", ""),
		// Only the outage scenario fetches it, while policy refuses
		// versions not yet cached, so the engine never caches it.
		{Ecosystem: NPM, Name: "airlock-fixture-uncached", Versions: []Version{{Version: "1.0.0", Age: 365 * day}}, Unseeded: true},
		{Ecosystem: NPM, Name: "airlock-fixture-unseen", Versions: []Version{{Version: "1.0.0", Age: 365 * day}}, Unseeded: true},
	}}
}

// validate reports every problem with the catalog at once.
func (c Catalog) validate() error {
	var errs []error
	seen := map[string]bool{}
	for _, p := range c.Packages {
		key := p.Ecosystem + "/" + p.Name
		switch {
		case p.Ecosystem != NPM && p.Ecosystem != PyPI && p.Ecosystem != Golang &&
			p.Ecosystem != Cargo && p.Ecosystem != Gem:
			errs = append(errs, fmt.Errorf("%s: unknown ecosystem", key))
		case p.Name == "":
			errs = append(errs, fmt.Errorf("%s: empty name", key))
		case seen[key]:
			errs = append(errs, fmt.Errorf("%s: duplicate package", key))
		case len(p.Versions) == 0:
			errs = append(errs, fmt.Errorf("%s: no versions", key))
		}
		seen[key] = true
		for _, v := range p.Versions {
			if !semver.IsValid("v" + trimV(v.Version)) {
				errs = append(errs, fmt.Errorf("%s: version %q is not semver", key, v.Version))
			}
			if p.Ecosystem == Golang && v.Version[0] != 'v' {
				errs = append(errs, fmt.Errorf("%s: Go version %q needs a v prefix", key, v.Version))
			}
		}
	}
	return errors.Join(errs...)
}

// sortedVersions returns the package's versions in ascending semver order.
func (p Package) sortedVersions() []Version {
	vs := append([]Version(nil), p.Versions...)
	sort.Slice(vs, func(i, j int) bool {
		return semver.Compare("v"+trimV(vs[i].Version), "v"+trimV(vs[j].Version)) < 0
	})
	return vs
}

func trimV(v string) string {
	if len(v) > 0 && v[0] == 'v' {
		return v[1:]
	}
	return v
}
