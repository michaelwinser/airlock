package identity

import (
	"errors"
	"fmt"
	"strings"
)

// Limits on identity parts. Long enough for nested project paths and any CI
// run identifier; short enough to bound log and ledger rows.
const (
	MaxProjectLen = 128
	MaxBuildLen   = 128
)

// Separator divides project from build. It is URL-safe and appears in
// neither part.
const Separator = "~"

// Identity is a project and, optionally, one build of it.
type Identity struct {
	Project string
	Build   string // empty when the client named no build
}

// Anonymous is recorded for requests with no identity when the edge admits
// them (identity.allowAnonymous). It is not a valid project name, so it
// cannot be claimed.
const Anonymous = "anonymous:"

// ErrInvalid is wrapped by every Parse error.
var ErrInvalid = errors.New("invalid identity")

// String returns the canonical `<project>[~<build>]` form.
func (id Identity) String() string {
	if id.Build == "" {
		return id.Project
	}
	return id.Project + Separator + id.Build
}

// Parse validates s. Errors wrap ErrInvalid and explain the rule broken, in
// words fit to show a client.
func Parse(s string) (Identity, error) {
	project, build, hasBuild := strings.Cut(s, Separator)
	if err := checkProject(project); err != nil {
		return Identity{}, err
	}
	if hasBuild {
		if err := checkBuild(build); err != nil {
			return Identity{}, err
		}
	}
	return Identity{Project: project, Build: build}, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// checkProject: one or more `/`-separated segments, each starting with a
// lowercase letter or digit, then lowercase letters, digits, `.`, `_` or `-`.
func checkProject(p string) error {
	switch {
	case p == "":
		return invalid("the project name is empty")
	case len(p) > MaxProjectLen:
		return invalid("the project name is longer than %d characters", MaxProjectLen)
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" {
			return invalid("project %q has an empty path segment", p)
		}
		if !alnumLower(seg[0]) {
			return invalid("project %q: each path segment must start with a lowercase letter or digit", p)
		}
		for i := 1; i < len(seg); i++ {
			c := seg[i]
			if c >= 'A' && c <= 'Z' {
				return invalid("project %q: project names are lowercase", p)
			}
			if !alnumLower(c) && c != '.' && c != '_' && c != '-' {
				return invalid("project %q contains %q; use lowercase letters, digits, '.', '_', '-' and '/'", p, string(c))
			}
		}
	}
	return nil
}

// checkBuild: letters (either case), digits, `.`, `_` or `-`, starting with a
// letter or digit, so any CI run ID fits.
func checkBuild(b string) error {
	switch {
	case b == "":
		return invalid("the build after %q is empty; omit %q to name no build", Separator, Separator)
	case len(b) > MaxBuildLen:
		return invalid("the build is longer than %d characters", MaxBuildLen)
	case !alnum(b[0]):
		return invalid("build %q must start with a letter or digit", b)
	}
	for i := 1; i < len(b); i++ {
		if c := b[i]; !alnum(c) && c != '.' && c != '_' && c != '-' {
			return invalid("build %q contains %q; use letters, digits, '.', '_' and '-'", b, string(c))
		}
	}
	return nil
}

func alnumLower(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
func alnum(c byte) bool      { return alnumLower(c) || (c >= 'A' && c <= 'Z') }
