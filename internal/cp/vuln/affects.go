package vuln

import (
	"strings"

	"github.com/git-pkgs/vers"
	"github.com/git-pkgs/vulns"
)

// Affects reports whether the advisory affects one version of a package,
// named by its versionless package URL in the catalog's spelling. A
// withdrawn advisory affects nothing.
//
// It follows the OSV schema's evaluation: a version is affected if the
// advisory lists it, or if a SEMVER or ECOSYSTEM range introduces it at or
// before the version with no fix at or before the version, nor a
// last_affected before it, since. Versions compare by the ecosystem's own
// rules (git-pkgs/vers). GIT ranges, which name commits, are not used:
// the catalog holds released versions.
func (a Advisory) Affects(pkg, version string) bool {
	if !a.Withdrawn.IsZero() || version == "" {
		return false
	}
	for _, af := range a.OSV.Affected {
		p, ok := PackageURL(af.Package.Ecosystem, af.Package.Name)
		if !ok || p != pkg {
			continue
		}
		scheme, _ := EcosystemByOSV(af.Package.Ecosystem)
		if affectedVersion(af, scheme.PURLType, version) {
			return true
		}
	}
	return false
}

func affectedVersion(af vulns.Affected, scheme, version string) bool {
	v := comparable(scheme, version)
	for _, listed := range af.Versions {
		if compare(scheme, v, comparable(scheme, listed)) == 0 {
			return true
		}
	}
	for _, r := range af.Ranges {
		if (r.Type == "SEMVER" || r.Type == "ECOSYSTEM") && inRange(r.Events, scheme, v) {
			return true
		}
	}
	return false
}

// inRange reports whether some introduced event at or before v opens an
// interval that no fixed event at or before v, and no last_affected event
// before v, closes again. The events need not be sorted.
func inRange(events []vulns.Event, scheme, v string) bool {
	for _, start := range events {
		if start.Introduced == "" {
			continue
		}
		intro := comparable(scheme, start.Introduced)
		if start.Introduced != "0" && compare(scheme, intro, v) > 0 {
			continue
		}
		if !closed(events, scheme, start.Introduced, intro, v) {
			return true
		}
	}
	return false
}

func closed(events []vulns.Event, scheme, rawIntro, intro, v string) bool {
	after := func(x string) bool { return rawIntro == "0" || compare(scheme, x, intro) >= 0 }
	for _, e := range events {
		if e.Fixed != "" {
			f := comparable(scheme, e.Fixed)
			if after(f) && compare(scheme, f, v) <= 0 {
				return true
			}
		}
		if e.LastAffected != "" {
			l := comparable(scheme, e.LastAffected)
			if after(l) && compare(scheme, l, v) < 0 {
				return true
			}
		}
	}
	return false
}

// comparable puts a version in the form vers compares for the scheme. Go
// versions carry a "v" in the catalog and none in OSV; both are compared
// without it, as semver.
func comparable(scheme, version string) string {
	if scheme == "golang" {
		return strings.TrimPrefix(version, "v")
	}
	return version
}

func compare(scheme, a, b string) int {
	if scheme == "golang" {
		scheme = "semver"
	}
	return vers.CompareWithScheme(a, b, scheme)
}

// FixedIn returns the lowest version that the advisory says fixes it for
// a package, above version; empty if it names none.
func (a Advisory) FixedIn(pkg, version string) string {
	best := ""
	for _, af := range a.OSV.Affected {
		p, ok := PackageURL(af.Package.Ecosystem, af.Package.Name)
		if !ok || p != pkg {
			continue
		}
		scheme, _ := EcosystemByOSV(af.Package.Ecosystem)
		best = lowestFixAbove(af, scheme.PURLType, comparable(scheme.PURLType, version), best)
	}
	if best != "" && strings.HasPrefix(pkg, "pkg:golang/") && !strings.HasPrefix(best, "v") {
		best = "v" + best // As Go writes it.
	}
	return best
}

// lowestFixAbove returns the lowest of best and af's fixed events above v.
func lowestFixAbove(af vulns.Affected, scheme, v, best string) string {
	for _, r := range af.Ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}
		for _, e := range r.Events {
			if e.Fixed == "" {
				continue
			}
			f := comparable(scheme, e.Fixed)
			if compare(scheme, f, v) > 0 && (best == "" || compare(scheme, f, comparable(scheme, best)) < 0) {
				best = e.Fixed
			}
		}
	}
	return best
}
