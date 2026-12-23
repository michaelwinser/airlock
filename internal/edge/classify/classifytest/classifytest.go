// Package classifytest holds checks shared by the classifiers' tests.
package classifytest

import (
	"testing"

	"github.com/git-pkgs/purl"

	"github.com/michaelwinser/airlock/internal/edge/classify"
)

// Run checks c against cases, which map a path below the ecosystem's
// prefix to the result it must give, and the invariants on each result.
func Run(t *testing.T, c classify.Classifier, purlType string, cases map[string]classify.Result) {
	t.Helper()
	for path, want := range cases {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			got := c.Classify(path)
			if got != want {
				t.Errorf("Classify(%q)\n got %+v\nwant %+v", path, got, want)
			}
			Invariants(t, purlType, got)
		})
	}
}

// Invariants fails t if r is not a well-formed result for purlType: the
// package URL parses, has the right type and no version, and an artifact
// has a version and file name. Fuzz tests call it on every input.
func Invariants(t *testing.T, purlType string, r classify.Result) {
	t.Helper()
	switch r.Kind {
	case classify.KindOther:
		if r != classify.Other {
			t.Fatalf("other result carries fields: %+v", r)
		}
		return
	case classify.KindArtifact:
		if r.Version == "" || r.Filename == "" {
			t.Fatalf("artifact without version or file name: %+v", r)
		}
	case classify.KindMetadata:
		if r.Filename != "" {
			t.Fatalf("metadata with a file name: %+v", r)
		}
	default:
		t.Fatalf("unknown kind: %+v", r)
	}
	p, err := purl.Parse(r.Package)
	if err != nil {
		t.Fatalf("package %q does not parse: %v", r.Package, err)
	}
	if p.Type != purlType || p.Version != "" || p.String() != r.Package {
		t.Fatalf("package %q: type %q, version %q, canonical %q", r.Package, p.Type, p.Version, p.String())
	}
	if r.Version == "" {
		return
	}
	v, err := purl.Parse(r.PURL())
	if err != nil || v.Version != r.Version || v.WithoutVersion().String() != r.Package {
		t.Fatalf("PURL() %q does not round-trip to %q@%q: %v", r.PURL(), r.Package, r.Version, err)
	}
}
