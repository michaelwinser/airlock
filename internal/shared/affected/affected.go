// Package affected decides whether an advisory affects a version, from
// the affected versions and ranges OSV gives for one package. Both planes
// use it: the control plane to match advisories to catalog versions, and
// the edge to match the snapshot's advisory index at admission, for
// versions the control plane has not seen.
//
// It follows the OSV schema's evaluation: a version is affected if it is
// listed, or if a SEMVER or ECOSYSTEM range introduces it at or before
// the version with no fix at or before the version, nor a last_affected
// before it, since. Versions compare by the ecosystem's own rules
// (git-pkgs/vers). GIT ranges, which name commits, are left out by the
// caller: only released versions are matched.
package affected

import (
	"strings"

	"github.com/git-pkgs/vers"
)

// Event is one event of a range.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Package is what one advisory says of one package: the versions it lists
// and its SEMVER or ECOSYSTEM ranges, each a list of events.
type Package struct {
	Versions []string  `json:"versions,omitempty"`
	Ranges   [][]Event `json:"ranges,omitempty"`
}

// Affects reports whether version is affected. scheme is the package URL
// type, such as npm or golang.
func (p Package) Affects(scheme, version string) bool {
	if version == "" {
		return false
	}
	v := Comparable(scheme, version)
	for _, listed := range p.Versions {
		if Compare(scheme, v, Comparable(scheme, listed)) == 0 {
			return true
		}
	}
	for _, r := range p.Ranges {
		if inRange(r, scheme, v) {
			return true
		}
	}
	return false
}

// inRange reports whether some introduced event at or before v opens an
// interval that no fixed event at or before v, and no last_affected event
// before v, closes again. The events need not be sorted.
func inRange(events []Event, scheme, v string) bool {
	for _, start := range events {
		if start.Introduced == "" {
			continue
		}
		intro := Comparable(scheme, start.Introduced)
		if start.Introduced != "0" && Compare(scheme, intro, v) > 0 {
			continue
		}
		if !closed(events, scheme, start.Introduced, intro, v) {
			return true
		}
	}
	return false
}

func closed(events []Event, scheme, rawIntro, intro, v string) bool {
	after := func(x string) bool { return rawIntro == "0" || Compare(scheme, x, intro) >= 0 }
	for _, e := range events {
		if e.Fixed != "" {
			f := Comparable(scheme, e.Fixed)
			if after(f) && Compare(scheme, f, v) <= 0 {
				return true
			}
		}
		if e.LastAffected != "" {
			l := Comparable(scheme, e.LastAffected)
			if after(l) && Compare(scheme, l, v) < 0 {
				return true
			}
		}
	}
	return false
}

// Comparable puts a version in the form Compare compares for the scheme.
// Go versions carry a "v" in package URLs and none in OSV; both are
// compared without it, as semver.
func Comparable(scheme, version string) string {
	if scheme == "golang" {
		return strings.TrimPrefix(version, "v")
	}
	return version
}

// Compare compares two versions by the scheme's rules.
func Compare(scheme, a, b string) int {
	if scheme == "golang" {
		scheme = "semver"
	}
	return vers.CompareWithScheme(a, b, scheme)
}
