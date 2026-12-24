// Package builds answers the edge's own build endpoints (ADR-0016): a CI
// job sends its build's metadata and the lockfiles or SBOMs it declares,
// with the identity it fetches packages under, and the edge ships them to
// the control plane as build.metadata and build.declared events.
package builds

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/git-pkgs/manifests"
	"github.com/git-pkgs/purl"
	gsbom "github.com/git-pkgs/sbom"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/builtin"
)

// Limits on a declared file (ADR-0016, ARCH-SEC-5).
const (
	MaxFileBytes  = 10 << 20
	MaxComponents = 50000
	maxFileName   = 255
)

// Component is a declared package version, its package URL normalized as
// the edge classifies downloads, so declared and observed compare.
type Component struct {
	PURL    string // versionless
	Version string
	Scope   string // runtime, development, … when the file says
}

// Declared is what a file declares.
type Declared struct {
	Ecosystem  string // the file's, such as npm; "sbom" for an SBOM
	Components []Component
	// Skipped counts entries with no exact version (an unpinned
	// requirements.txt line) or no package URL.
	Skipped int
}

// served are the package URL types the edge serves: the catalog holds
// only these, so an SBOM's other components are skipped.
var served = func() map[string]bool {
	m := map[string]bool{}
	for t := range builtin.Registry() {
		m[t] = true
	}
	return m
}()

// ErrNotLockfile is a manifest, which states constraints, not versions.
var ErrNotLockfile = errors.New("not a lockfile")

// Parse reads a lockfile or SBOM. name is the file's name, which says
// which lockfile it is (package-lock.json, go.sum, …).
func Parse(name string, body []byte) (Declared, error) {
	name = path.Base(name)
	if t := gsbom.Detect(body); t != gsbom.TypeUnknown {
		return parseSBOM(body)
	}
	r, err := manifests.Parse(name, body)
	if err != nil {
		var unknown *manifests.UnknownFileError
		if errors.As(err, &unknown) {
			return Declared{}, fmt.Errorf("%s is not a lockfile or SBOM Airlock reads (docs/ci.md)", name)
		}
		return Declared{}, fmt.Errorf("parse %s: %w", name, err)
	}
	pinnedOnly := false
	switch r.Kind {
	case manifests.Lockfile, manifests.Supplement:
	case manifests.Manifest:
		// pip freeze and pip-compile write exact pins into requirements
		// files: those are as good as a lockfile.
		if r.Ecosystem != "pypi" || !strings.HasSuffix(name, ".txt") {
			return Declared{}, fmt.Errorf("%w: %s states version constraints; upload its lockfile instead", ErrNotLockfile, name)
		}
		pinnedOnly = true
	default:
		return Declared{}, fmt.Errorf("%w: %s", ErrNotLockfile, name)
	}
	d := Declared{Ecosystem: r.Ecosystem}
	for _, dep := range r.Dependencies {
		eco := cmp.Or(dep.Ecosystem, r.Ecosystem)
		version := dep.Version
		if pinnedOnly {
			v, ok := strings.CutPrefix(version, "==")
			if !ok || v == "" || strings.ContainsAny(v, "*,<>!~ ") {
				d.Skipped++
				continue
			}
			version = v
		}
		if !d.add(purlType(eco), dep.Name, version, string(dep.Scope)) {
			d.Skipped++
		}
	}
	return d.done()
}

func parseSBOM(body []byte) (Declared, error) {
	s, err := gsbom.Parse(body)
	if err != nil {
		return Declared{}, fmt.Errorf("parse SBOM: %w", err)
	}
	d := Declared{Ecosystem: "sbom"}
	for i := range s.Packages {
		p := &s.Packages[i]
		if !d.addPURL(p.PURL()) {
			d.Skipped++
		}
	}
	return d.done()
}

// purlType maps a manifests ecosystem to its package URL type.
func purlType(eco string) string {
	switch eco {
	case "go":
		return "golang"
	case "rubygems":
		return "gem"
	}
	return eco
}

// addPURL adds a component from a versioned package URL.
func (d *Declared) addPURL(raw string) bool {
	if raw == "" {
		return false
	}
	p, err := purl.Parse(raw)
	if err != nil || p.Version == "" {
		return false
	}
	return d.add(p.Type, p.FullName(), p.Version, "")
}

func (d *Declared) add(purlType, name, version, scope string) bool {
	if name == "" || version == "" || !served[purlType] {
		return false
	}
	pkg, err := classify.Package(purlType, name)
	if err != nil {
		return false
	}
	if purlType == "golang" && !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	d.Components = append(d.Components, Component{PURL: pkg, Version: version, Scope: scope})
	return true
}

// done sorts and deduplicates the components and checks their number.
func (d Declared) done() (Declared, error) {
	slices.SortFunc(d.Components, func(a, b Component) int {
		return cmp.Or(strings.Compare(a.PURL, b.PURL), strings.Compare(a.Version, b.Version))
	})
	d.Components = slices.CompactFunc(d.Components, func(a, b Component) bool { return a.PURL == b.PURL && a.Version == b.Version })
	if len(d.Components) > MaxComponents {
		return Declared{}, fmt.Errorf("%d components, more than the %d Airlock reads from one file", len(d.Components), MaxComponents)
	}
	return d, nil
}
