package archtest

import (
	"fmt"
	"sort"
	"strings"
)

// Module is the Go module path of this repository.
const Module = "github.com/michaelwinser/airlock"

// Package is the subset of `go list -json` output the rules need.
type Package struct {
	ImportPath string
	Imports    []string
}

// Violation is one forbidden import.
type Violation struct {
	Rule     string
	Importer string
	Imported string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s: %s imports %s", v.Rule, v.Importer, v.Imported)
}

// prefixRule forbids packages under From from importing packages under any
// of Forbidden. Paths are relative to Module unless they contain a dot in
// their first element (external modules).
type prefixRule struct {
	ID        string
	From      string
	Forbidden []string
}

var prefixRules = []prefixRule{
	{"ARCH-LAYOUT-1", "internal/shared", []string{"internal/cp", "internal/edge", "internal/ctl"}},
	{"ARCH-LAYOUT-2", "internal/edge", []string{"internal/cp", "internal/ctl"}},
	{"ARCH-LAYOUT-2", "internal/cp", []string{"internal/edge", "internal/ctl"}},
	{"ARCH-LAYOUT-3", "internal/ctl", []string{"internal/cp", "internal/edge"}},
	{"ARCH-LAYOUT-2", "cmd/airlock-edge", []string{"internal/cp", "internal/ctl"}},
	{"ARCH-LAYOUT-2", "cmd/airlock-cp", []string{"internal/edge", "internal/ctl"}},
	{"ARCH-LAYOUT-3", "cmd/airlockctl", []string{"internal/cp", "internal/edge"}},
	{"ARCH-LAYOUT-2", "internal/clamav", []string{"internal/cp", "internal/edge", "internal/ctl"}},
	{"ARCH-LAYOUT-2", "cmd/airlock-clamav", []string{"internal/cp", "internal/edge", "internal/ctl"}},
	{"ARCH-ENG-2", "", []string{"github.com/git-pkgs/proxy"}},
}

// Check returns every violation in pkgs, sorted for stable output.
func Check(pkgs []Package) []Violation {
	var out []Violation
	for _, p := range pkgs {
		rel, ok := relative(p.ImportPath)
		if !ok {
			continue
		}
		for _, imp := range p.Imports {
			out = append(out, checkPrefixRules(rel, p.ImportPath, imp)...)
			if v, bad := checkModuleRoot(rel, p.ImportPath, imp); bad {
				out = append(out, v)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func checkPrefixRules(rel, importer, imp string) []Violation {
	var out []Violation
	for _, r := range prefixRules {
		if !under(rel, r.From) {
			continue
		}
		for _, f := range r.Forbidden {
			if under(target(imp), f) {
				out = append(out, Violation{Rule: r.ID, Importer: importer, Imported: imp})
			}
		}
	}
	return out
}

// compositionRoots construct the control plane's implementations and inject
// them (ARCH-MOD-2): main, and the app package it delegates to so that
// main stays wiring-only (ARCH-LAYOUT-4).
var compositionRoots = []string{"cmd/airlock-cp", "internal/cp/app"}

// checkModuleRoot enforces ARCH-MOD-1: code outside control-plane module X
// may import only X's root package (internal/cp/X), never its sub-packages,
// except in the composition roots.
func checkModuleRoot(rel, importer, imp string) (Violation, bool) {
	impRel, ok := relative(imp)
	if !ok || !under(impRel, "internal/cp") {
		return Violation{}, false
	}
	for _, root := range compositionRoots {
		if under(rel, root) {
			return Violation{}, false
		}
	}
	parts := strings.Split(impRel, "/")
	if len(parts) <= 3 { // internal/cp/<module>
		return Violation{}, false
	}
	moduleRoot := strings.Join(parts[:3], "/")
	if under(rel, moduleRoot) {
		return Violation{}, false
	}
	return Violation{Rule: "ARCH-MOD-1", Importer: importer, Imported: imp}, true
}

// relative strips the module prefix; ok is false for packages outside it.
func relative(path string) (string, bool) {
	if path == Module {
		return "", true
	}
	rest, ok := strings.CutPrefix(path, Module+"/")
	return rest, ok
}

// target returns the comparable form of an import: relative for this
// module's packages, the full path otherwise.
func target(imp string) string {
	if rel, ok := relative(imp); ok {
		return rel
	}
	return imp
}

// under reports whether path is prefix or a sub-path of it. An empty prefix
// matches everything.
func under(path, prefix string) bool {
	if prefix == "" {
		return true
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}
