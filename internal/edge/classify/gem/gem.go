// Package gem classifies RubyGems requests as the engine serves them under
// /gem/ (the compact index, https://guides.rubygems.org/rubygems-org-compact-index-api/,
// and the legacy endpoints Bundler still uses):
//
//	versions, names, *specs.4.8.gz             index roots (other)
//	info/<name>                                 compact index entry (metadata)
//	quick/Marshal.4.8/<file>.gemspec.rz         one version's gemspec (metadata)
//	gems/<file>.gem                             the gem (artifact)
//
// A gem file is <name>-<version>[-<platform>]. Names and platforms may
// both contain "-" ("aws-sdk-s3", "x86_64-linux-gnu"), versions may not,
// and a name segment rarely starts with a digit; so the version is the
// first segment, other than the very first, that starts with a digit.
// The platform is not part of the package URL; it stays in the file name.
package gem

import (
	"strings"

	"github.com/michaelwinser/airlock/internal/edge/classify"
)

// Type is the RubyGems PURL type.
const Type = "gem"

// Classifier classifies RubyGems paths.
type Classifier struct{}

// Classify implements classify.Classifier.
func (Classifier) Classify(path string) classify.Result {
	segs := strings.Split(path, "/")
	switch {
	case len(segs) == 2 && segs[0] == "info" && validName(segs[1]):
		return classify.Metadata(Type, segs[1], "")
	case len(segs) == 2 && segs[0] == "gems":
		stem, ok := strings.CutSuffix(segs[1], ".gem")
		if !ok {
			return classify.Other
		}
		name, version, ok := parseFile(stem)
		if !ok {
			return classify.Other
		}
		return classify.Artifact(Type, name, version, segs[1])
	case len(segs) == 3 && segs[0] == "quick" && segs[1] == "Marshal.4.8":
		stem, ok := strings.CutSuffix(segs[2], ".gemspec.rz")
		if !ok {
			return classify.Other
		}
		name, version, ok := parseFile(stem)
		if !ok {
			return classify.Other
		}
		return classify.Metadata(Type, name, version)
	}
	return classify.Other
}

// parseFile splits <name>-<version>[-<platform>].
func parseFile(stem string) (name, version string, ok bool) {
	parts := strings.Split(stem, "-")
	for i := 1; i < len(parts); i++ {
		if parts[i] == "" || !strings.ContainsRune("0123456789", rune(parts[i][0])) {
			continue
		}
		name, version = strings.Join(parts[:i], "-"), parts[i]
		if !validName(name) || !validVersion(version) || !validPlatform(parts[i+1:]) {
			return "", "", false
		}
		return name, version, true
	}
	return "", "", false
}

// validName accepts RubyGems names: ASCII letters, digits, "-", "_" and
// ".", with at least one letter or digit first.
func validName(s string) bool {
	if s == "" || !alnum(rune(s[0])) {
		return false
	}
	for _, r := range s {
		if !alnum(r) && r != '-' && r != '_' && r != '.' {
			return false
		}
	}
	return true
}

// validVersion accepts Gem::Version strings: segments of digits or
// letters separated by "." ("1.16.0", "7.1.0.rc1").
func validVersion(s string) bool {
	if s == "" || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !alnum(r) && r != '.' {
			return false
		}
	}
	return true
}

func validPlatform(parts []string) bool {
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if !alnum(r) && r != '_' && r != '.' {
				return false
			}
		}
	}
	return true
}

func alnum(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}
