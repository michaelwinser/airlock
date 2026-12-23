package classify

import (
	"errors"
	"strings"

	"github.com/git-pkgs/purl"
)

// Kind says what a request fetched.
type Kind string

// Kinds. Only artifacts become usage events; metadata is counted in rollups
// (DESIGN §8.2).
const (
	// KindArtifact is a package file: a tarball, wheel, module zip, crate
	// or gem. Its version is always known.
	KindArtifact Kind = "artifact"
	// KindMetadata describes a package or one of its versions: an npm
	// packument, a PyPI project page, a Go version list or .mod file, a
	// Cargo index entry, a RubyGems info file.
	KindMetadata Kind = "metadata"
	// KindOther is anything else under the ecosystem's prefix: index roots,
	// registry configuration, Go checksum database lookups.
	KindOther Kind = "other"
)

// Result is what a request fetched.
type Result struct {
	Kind Kind
	// Package is the package URL without a version, normalized for its
	// ecosystem (ARCH-DATA-7), for example pkg:npm/%40types/node. Empty
	// when the request names no single package.
	Package string
	// Version is the version, as the ecosystem writes it (Go keeps its
	// "v"). Always set for artifacts; set for metadata about one version.
	Version string
	// Filename is the artifact's file name, for artifacts only.
	Filename string
}

// PURL is the package URL with its version, or Package when the version is
// unknown.
func (r Result) PURL() string {
	if r.Package == "" || r.Version == "" {
		return r.Package
	}
	p, err := purl.Parse(r.Package)
	if err != nil { // Not reachable: Package is built by New.
		return r.Package
	}
	return p.WithVersion(r.Version).String()
}

// Other is the result for a request that names no package.
var Other = Result{Kind: KindOther}

// Classifier classifies the requests of one ecosystem. Path is the decoded
// URL path with the ecosystem's gateway prefix removed, for example
// "lodash/-/lodash-4.17.21.tgz" for npm. Classify never fails: a path it
// does not recognize is Other.
type Classifier interface {
	Classify(path string) Result
}

// Registry maps a PURL type (npm, pypi, golang, cargo, gem) to its
// classifier. It is the only place that switches on ecosystem
// (ARCH-ECO-2); builtin.Registry returns the day-one set.
type Registry map[string]Classifier

// Classify classifies path for ecosystem, or returns Other when the
// ecosystem has no classifier.
func (r Registry) Classify(ecosystem, path string) Result {
	c, ok := r[ecosystem]
	if !ok {
		return Other
	}
	return c.Classify(path)
}

// ErrInvalid reports a name or version that cannot form a package URL.
var ErrInvalid = errors.New("invalid package name or version")

// maxComponent bounds a name or version, far above any real one, so a
// hostile path cannot make records or events large.
const maxComponent = 512

// Package builds the versionless package URL for a name already normalized
// by the ecosystem's rules. The name may carry a namespace ("@types/node",
// "rsc.io/quote"), which purl splits by type. Package URLs carry no
// qualifiers: variants of one version (a gem's platform, a wheel's tags)
// are told apart by Result.Filename.
func Package(purlType, name string) (string, error) {
	if !valid(name) {
		return "", ErrInvalid
	}
	p := purl.MakePURL(purlType, name, "")
	if p == nil || p.Name == "" {
		return "", ErrInvalid
	}
	return p.String(), nil
}

// Artifact returns an artifact result, or Other if name or version is
// unusable.
func Artifact(purlType, name, version, filename string) Result {
	return withPackage(Result{Kind: KindArtifact, Version: version, Filename: filename}, purlType, name)
}

// Metadata returns a metadata result about name (and version, if not
// empty), or Other if name or version is unusable.
func Metadata(purlType, name, version string) Result {
	return withPackage(Result{Kind: KindMetadata, Version: version}, purlType, name)
}

func withPackage(r Result, purlType, name string) Result {
	if r.Kind == KindArtifact && r.Version == "" {
		return Other
	}
	if r.Version != "" && !valid(r.Version) {
		return Other
	}
	pkg, err := Package(purlType, name)
	if err != nil {
		return Other
	}
	r.Package = pkg
	return r
}

// valid rejects empty, oversized and control-character components. Each
// classifier checks its ecosystem's own grammar first.
func valid(s string) bool {
	if s == "" || len(s) > maxComponent {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
