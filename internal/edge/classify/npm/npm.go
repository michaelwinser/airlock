// Package npm classifies npm registry requests as the engine serves them
// under /npm/ (https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md):
//
//	<name>                    packument (metadata)
//	<name>/<version>          one version's manifest (metadata)
//	<name>/-/<base>-<v>.tgz   tarball (artifact)
//	-/...                     search, audit, ping (other)
//
// <name> is "pkg" or "@scope/pkg"; clients may send the scope separator as
// %2f, which the gateway has already decoded. <base> is the name without
// its scope.
package npm

import (
	"strings"

	"github.com/michaelwinser/airlock/internal/edge/classify"
)

// Type is the npm PURL type.
const Type = "npm"

// Classifier classifies npm paths.
type Classifier struct{}

// Classify implements classify.Classifier.
func (Classifier) Classify(path string) classify.Result {
	name, rest, ok := splitName(path)
	if !ok {
		return classify.Other
	}
	switch {
	case rest == "":
		return classify.Metadata(Type, name, "")
	case strings.HasPrefix(rest, "-/"):
		return tarball(name, strings.TrimPrefix(rest, "-/"))
	case !strings.Contains(rest, "/"):
		// A version or a dist-tag ("latest"); only a version is recorded.
		if !isVersion(rest) {
			return classify.Metadata(Type, name, "")
		}
		return classify.Metadata(Type, name, rest)
	}
	return classify.Other
}

// splitName splits path into the package name and what follows it.
func splitName(path string) (name, rest string, ok bool) {
	segs := strings.SplitN(path, "/", 3)
	n := 1
	if strings.HasPrefix(segs[0], "@") {
		n = 2
	}
	if len(segs) < n {
		return "", "", false
	}
	for _, s := range segs[:n] {
		if !validSegment(s) {
			return "", "", false
		}
	}
	if n == 2 && len(segs[0]) == 1 { // "@" alone
		return "", "", false
	}
	name = strings.Join(segs[:n], "/")
	if len(segs) > n {
		rest = strings.Join(segs[n:], "/")
		if rest == "" { // trailing slash
			return "", "", false
		}
	}
	if n == 1 && strings.HasPrefix(name, "-") { // "-/v1/search" and friends
		return "", "", false
	}
	return name, rest, true
}

// tarball classifies "<base>-<version>.tgz".
func tarball(name, file string) classify.Result {
	base := name[strings.LastIndex(name, "/")+1:]
	v, ok := strings.CutPrefix(file, base+"-")
	if !ok {
		return classify.Other
	}
	v, ok = strings.CutSuffix(v, ".tgz")
	if !ok || !isVersion(v) {
		return classify.Other
	}
	return classify.Artifact(Type, name, v, file)
}

// validSegment accepts the characters npm allows in names
// (validate-npm-package-name: URL-safe, no leading dot or underscore for
// new names; old names may have capitals).
func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !alnum(r) && !strings.ContainsRune("-._~@!*'()", r) {
			return false
		}
	}
	return !strings.Contains(s[1:], "@")
}

// isVersion accepts semver-shaped strings: a digit first, then the
// characters semver allows.
func isVersion(s string) bool {
	if s == "" || !digit(rune(s[0])) {
		return false
	}
	for _, r := range s {
		if !alnum(r) && !strings.ContainsRune(".-+", r) {
			return false
		}
	}
	return true
}

func alnum(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || digit(r) }

func digit(r rune) bool { return r >= '0' && r <= '9' }
