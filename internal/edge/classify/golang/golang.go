// Package golang classifies Go module proxy requests as the engine serves
// them under /go/ (the GOPROXY protocol, https://go.dev/ref/mod#goproxy-protocol):
//
//	<module>/@v/list            version list (metadata)
//	<module>/@latest            latest version (metadata)
//	<module>/@v/<version>.info  version info (metadata)
//	<module>/@v/<version>.mod   go.mod file (metadata)
//	<module>/@v/<version>.zip   module zip (artifact)
//	sumdb/...                   checksum database proxy (other)
//
// Module paths and versions are case-encoded on the wire ("!" before a
// lowercase letter stands for its capital); they are decoded and checked
// with golang.org/x/mod/module. Package URLs keep the module path's case
// and the version's "v", as the purl spec's golang type does.
package golang

import (
	"strings"

	"golang.org/x/mod/module"

	"github.com/michaelwinser/airlock/internal/edge/classify"
)

// Type is the Go PURL type.
const Type = "golang"

// Classifier classifies Go module proxy paths.
type Classifier struct{}

// Classify implements classify.Classifier.
func (Classifier) Classify(path string) classify.Result {
	if strings.HasPrefix(path, "sumdb/") {
		return classify.Other
	}
	if escaped, ok := strings.CutSuffix(path, "/@latest"); ok {
		return metadata(escaped, "")
	}
	escaped, file, ok := strings.Cut(path, "/@v/")
	if !ok || strings.Contains(file, "/") {
		return classify.Other
	}
	if file == "list" {
		return metadata(escaped, "")
	}
	i := strings.LastIndex(file, ".")
	if i < 0 {
		return classify.Other
	}
	escVersion, ext := file[:i], file[i:]
	switch ext {
	case ".info", ".mod":
		return metadata(escaped, escVersion)
	case ".zip":
		mod, version, ok := decode(escaped, escVersion)
		if !ok {
			return classify.Other
		}
		return classify.Artifact(Type, mod, version, file)
	}
	return classify.Other
}

// metadata classifies a request about a module. A .info request may name a
// query rather than a version ("master.info" resolves a branch); it is
// metadata about the module, with no version.
func metadata(escaped, escVersion string) classify.Result {
	if mod, version, ok := decode(escaped, escVersion); ok {
		return classify.Metadata(Type, mod, version)
	}
	if mod, _, ok := decode(escaped, ""); ok {
		return classify.Metadata(Type, mod, "")
	}
	return classify.Other
}

// decode unescapes a module path and, if given, a version, and checks
// that they form a valid module version (including the major-version
// suffix rule).
func decode(escPath, escVersion string) (path, version string, ok bool) {
	path, err := module.UnescapePath(escPath)
	if err != nil {
		return "", "", false
	}
	if escVersion == "" {
		return path, "", module.CheckPath(path) == nil
	}
	version, err = module.UnescapeVersion(escVersion)
	if err != nil || module.Check(path, version) != nil {
		return "", "", false
	}
	return path, version, true
}
