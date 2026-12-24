package vuln

import (
	"strings"

	"github.com/git-pkgs/vulns"

	"github.com/michaelwinser/airlock/internal/shared/affected"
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
		if Package(af).Affects(scheme.PURLType, version) {
			return true
		}
	}
	return false
}

// Package is what the advisory says of one package in its OSV record, in
// the form internal/shared/affected evaluates: listed versions and the
// SEMVER and ECOSYSTEM ranges. GIT ranges, which name commits, are left
// out: the catalog holds released versions.
func Package(af vulns.Affected) affected.Package {
	p := affected.Package{Versions: af.Versions}
	for _, r := range af.Ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}
		events := make([]affected.Event, 0, len(r.Events))
		for _, e := range r.Events {
			events = append(events, affected.Event{Introduced: e.Introduced, Fixed: e.Fixed, LastAffected: e.LastAffected})
		}
		p.Ranges = append(p.Ranges, events)
	}
	return p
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
		best = lowestFixAbove(af, scheme.PURLType, affected.Comparable(scheme.PURLType, version), best)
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
			f := affected.Comparable(scheme, e.Fixed)
			if affected.Compare(scheme, f, v) > 0 && (best == "" || affected.Compare(scheme, f, affected.Comparable(scheme, best)) < 0) {
				best = e.Fixed
			}
		}
	}
	return best
}
