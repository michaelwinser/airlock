// Package pypi classifies PyPI requests as the engine serves them under
// /pypi/:
//
//	simple/<project>/                    project page, PEP 503 (metadata)
//	pypi/<project>/json                  JSON API (metadata)
//	pypi/<project>/<version>/json        JSON API for one version (metadata)
//	packages/.../<file>                  a distribution file (artifact)
//	packages/.../<file>.metadata         its core metadata, PEP 658 (metadata)
//
// Distribution file names follow the binary distribution format (wheels,
// https://packaging.python.org/en/latest/specifications/binary-distribution-format/)
// or the source distribution format (sdists). Project names are normalized
// per PEP 503 (lowercase, runs of "-", "_" and "." become "-"), the form
// OSV and the purl spec's pypi type compare by. Versions are kept as
// written in the file name; modern tools write them PEP 440-normalized.
package pypi

import (
	"strings"

	"github.com/michaelwinser/airlock/internal/edge/classify"
)

// Type is the PyPI PURL type.
const Type = "pypi"

// Classifier classifies PyPI paths.
type Classifier struct{}

// Classify implements classify.Classifier.
func (Classifier) Classify(path string) classify.Result {
	segs := strings.Split(path, "/")
	switch {
	case len(segs) == 3 && segs[0] == "simple" && segs[2] == "":
		return metadata(segs[1], "")
	case len(segs) == 3 && segs[0] == "pypi" && segs[2] == "json":
		return metadata(segs[1], "")
	case len(segs) == 4 && segs[0] == "pypi" && segs[3] == "json":
		return metadata(segs[1], segs[2])
	case len(segs) >= 2 && segs[0] == "packages":
		return file(segs[len(segs)-1])
	}
	return classify.Other
}

func metadata(project, version string) classify.Result {
	if !validName(project) || (version != "" && !validVersion(version)) {
		return classify.Other
	}
	return classify.Metadata(Type, Normalize(project), version)
}

// file classifies a distribution file name.
func file(name string) classify.Result {
	dist, isMeta := strings.CutSuffix(name, ".metadata")
	project, version, ok := parseFilename(dist)
	if !ok {
		return classify.Other
	}
	if isMeta {
		return classify.Metadata(Type, project, version)
	}
	return classify.Artifact(Type, project, version, name)
}

// sdistSuffixes are source distribution archive extensions, current and
// legacy.
var sdistSuffixes = []string{".tar.gz", ".zip", ".tar.bz2", ".tar.xz", ".tgz", ".tar"}

// parseFilename returns the normalized project and the version a
// distribution file name encodes.
func parseFilename(name string) (project, version string, ok bool) {
	if stem, isWheel := strings.CutSuffix(name, ".whl"); isWheel {
		// {distribution}-{version}(-{build})?-{python}-{abi}-{platform}.whl
		parts := strings.Split(stem, "-")
		if len(parts) != 5 && len(parts) != 6 {
			return "", "", false
		}
		return checked(parts[0], parts[1])
	}
	if stem, isEgg := strings.CutSuffix(name, ".egg"); isEgg {
		// {name}-{version}(-{pyver}(-{platform})?)?.egg
		parts := strings.Split(stem, "-")
		if len(parts) < 2 {
			return "", "", false
		}
		return checked(parts[0], parts[1])
	}
	for _, suf := range sdistSuffixes {
		if stem, isSdist := strings.CutSuffix(name, suf); isSdist {
			// {name}-{version}: legacy names may contain hyphens, versions
			// may not, so the version follows the last one.
			i := strings.LastIndex(stem, "-")
			if i < 0 {
				return "", "", false
			}
			return checked(stem[:i], stem[i+1:])
		}
	}
	return "", "", false
}

func checked(project, version string) (string, string, bool) {
	if !validName(project) || !validVersion(version) {
		return "", "", false
	}
	return Normalize(project), version, true
}

// Normalize returns the PEP 503 normalized form of a project name.
func Normalize(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	sep := false
	for _, r := range strings.ToLower(name) {
		if r == '-' || r == '_' || r == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		b.WriteRune(r)
	}
	return b.String()
}

// validName accepts PEP 508 names: ASCII letters and digits, with ".", "_"
// and "-" inside.
func validName(s string) bool {
	if s == "" || !alnum(rune(s[0])) || !alnum(rune(s[len(s)-1])) {
		return false
	}
	for _, r := range s {
		if !alnum(r) && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// validVersion accepts the characters PEP 440 versions use, starting with
// a digit (or "v", which PEP 440 permits and normalizes away).
func validVersion(s string) bool {
	if s == "" || !strings.ContainsRune("0123456789vV", rune(s[0])) {
		return false
	}
	for _, r := range s {
		if !alnum(r) && r != '.' && r != '+' && r != '!' && r != '_' {
			return false
		}
	}
	return true
}

func alnum(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}
