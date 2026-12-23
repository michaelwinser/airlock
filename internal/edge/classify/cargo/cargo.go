// Package cargo classifies Cargo sparse-registry requests as the engine
// serves them under /cargo/ (https://doc.rust-lang.org/cargo/reference/registry-index.html):
//
//	config.json                         registry configuration (other)
//	1/<name>, 2/<name>                  index entry, names of 1 or 2 chars (metadata)
//	3/<c>/<name>                        index entry, 3-char names (metadata)
//	<ab>/<cd>/<name>                    index entry, longer names (metadata)
//	crates/<name>/<version>/download    the .crate file (artifact)
//
// Index paths are lowercase, so a metadata result's name is lowercase; a
// download keeps the name as the index's "dl" template wrote it, which is
// the crate's published name. crates.io names are ASCII letters, digits,
// "-" and "_".
package cargo

import (
	"strings"

	"github.com/michaelwinser/airlock/internal/edge/classify"
)

// Type is the Cargo PURL type.
const Type = "cargo"

// Classifier classifies Cargo sparse-registry paths.
type Classifier struct{}

// Classify implements classify.Classifier.
func (Classifier) Classify(path string) classify.Result {
	segs := strings.Split(path, "/")
	if len(segs) == 4 && segs[0] == "crates" && segs[3] == "download" {
		name, version := segs[1], segs[2]
		if !validName(name) || !validVersion(version) {
			return classify.Other
		}
		return classify.Artifact(Type, name, version, name+"-"+version+".crate")
	}
	name := segs[len(segs)-1]
	if !validName(name) || name != strings.ToLower(name) || !indexPrefixOK(segs[:len(segs)-1], name) {
		return classify.Other
	}
	return classify.Metadata(Type, name, "")
}

// indexPrefixOK checks the directories of an index path against its name.
func indexPrefixOK(dirs []string, name string) bool {
	switch len(name) {
	case 1:
		return len(dirs) == 1 && dirs[0] == "1"
	case 2:
		return len(dirs) == 1 && dirs[0] == "2"
	case 3:
		return len(dirs) == 2 && dirs[0] == "3" && dirs[1] == name[:1]
	default:
		return len(dirs) == 2 && dirs[0] == name[:2] && dirs[1] == name[2:4]
	}
}

// validName accepts crates.io names: up to 64 ASCII letters, digits, "-"
// and "_", starting with a letter.
func validName(s string) bool {
	if s == "" || len(s) > 64 || !letter(rune(s[0])) {
		return false
	}
	for _, r := range s {
		if !letter(r) && !digit(r) && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// validVersion accepts semver-shaped strings, as Cargo requires.
func validVersion(s string) bool {
	if s == "" || !digit(rune(s[0])) {
		return false
	}
	for _, r := range s {
		if !letter(r) && !digit(r) && !strings.ContainsRune(".-+", r) {
			return false
		}
	}
	return true
}

func letter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

func digit(r rune) bool { return r >= '0' && r <= '9' }
