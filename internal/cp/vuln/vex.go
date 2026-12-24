package vuln

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/git-pkgs/vers"

	"github.com/michaelwinser/airlock/internal/shared/affected"
)

// VEXPrefix starts every VEX statement ID shown outside the control plane.
const VEXPrefix = "vex_"

// SourceManual marks statements people made, as opposed to those a
// report made (whose source is the report's).
const SourceManual = "manual"

// VEX is a statement of whether a vulnerability affects some versions of
// a package (DESIGN §7.6).
type VEX struct {
	ID       string // VEXPrefix and a ULID
	Advisory string // any ID of the vulnerability, such as a CVE
	Package  string // versionless package URL, in the catalog's spelling
	// Versions are the versions it covers: empty for all, one version, or
	// a vers range such as vers:npm/>=1.0.0|<2.0.0 (Go versions without
	// their v).
	Versions      string
	Status        string // a VEX status
	Justification string
	Detail        string
	Author        string // who said it: a person's name, or a report's source
	Source        string // SourceManual, or the report's source
	CreatedAt     time.Time
	RevokedAt     time.Time // zero while in force
	RevokedBy     string
}

// ErrInvalidVEX is a statement without what it needs.
var ErrInvalidVEX = errors.New("invalid VEX statement")

// ErrNotFound is a statement that does not exist.
var ErrNotFound = errors.New("not found")

var vexStatuses = []string{VEXNotAffected, VEXAffected, VEXFixed, VEXUnderInvestigation}

// Check reports what a new statement lacks: a not_affected statement
// must say why (justification or detail), as VEX requires.
func (s VEX) Check() error {
	var problems []string
	if s.Advisory == "" || len(s.Advisory) > 200 || strings.ContainsAny(s.Advisory, " \t\r\n") {
		problems = append(problems, "advisory must be a vulnerability ID, such as CVE-2021-23337")
	}
	if !slices.Contains(vexStatuses, s.Status) {
		problems = append(problems, fmt.Sprintf("status %q is not one of %s", s.Status, strings.Join(vexStatuses, ", ")))
	}
	if s.Status == VEXNotAffected && strings.TrimSpace(s.Justification+s.Detail) == "" {
		problems = append(problems, "a not_affected statement needs a justification or a detail saying why")
	}
	if strings.TrimSpace(s.Author) == "" {
		problems = append(problems, "say who makes the statement")
	}
	if len(s.Justification) > 200 || len(s.Detail) > 2000 {
		problems = append(problems, "justification is at most 200 characters and detail 2000")
	}
	if s.Versions != "" {
		if _, err := s.versionRange(); err != nil {
			problems = append(problems, err.Error())
		} else if t := purlType(s.Package); strings.HasPrefix(s.Versions, "vers:") && !strings.HasPrefix(s.Versions, "vers:"+t+"/") {
			problems = append(problems, fmt.Sprintf("versions %q: a %s package's range starts vers:%s/", s.Versions, t, t))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidVEX, strings.Join(problems, "; "))
	}
	return nil
}

// versionRange is Versions as a range, if it is one; nil for a single
// version.
func (s VEX) versionRange() (*vers.Range, error) {
	if !strings.HasPrefix(s.Versions, "vers:") {
		return nil, nil
	}
	r, err := vers.Parse(s.Versions)
	if err != nil {
		return nil, fmt.Errorf("versions %q is not a vers range, such as vers:npm/>=1.0.0|<2.0.0: %w", s.Versions, err)
	}
	return r, nil
}

// Covers reports whether s covers version of its package.
func (s VEX) Covers(version string) bool {
	switch r, err := s.versionRange(); {
	case s.Versions == "":
		return true
	case err != nil:
		return false
	case r == nil:
		return s.Versions == version
	default:
		return r.Contains(affected.Comparable(purlType(s.Package), version))
	}
}

func purlType(pkg string) string {
	t, _, _ := strings.Cut(strings.TrimPrefix(pkg, "pkg:"), "/")
	return t
}

// EffectiveVEX is the statement in force for a vulnerability known by ids
// in pkg@version: the newest of statements (newest first) that names one
// of ids and covers the version.
func EffectiveVEX(statements []VEX, ids []string, pkg, version string) (VEX, bool) {
	for _, s := range statements {
		if s.Package == pkg && s.RevokedAt.IsZero() && slices.Contains(ids, s.Advisory) && s.Covers(version) {
			return s, true
		}
	}
	return VEX{}, false
}

// VEXService records statements.
type VEXService interface {
	// AddVEX records a statement, and has the versions it covers decided
	// again. actor names who sent it, for the audit log.
	AddVEX(ctx context.Context, actor string, s VEX) (VEX, error)
	// RevokeVEX ends a statement in force; by names who did.
	RevokeVEX(ctx context.Context, actor, id, by string) (VEX, error)
	// VEX returns statements, newest first: those in force, or all.
	VEXStatements(ctx context.Context, all bool, pkg string) ([]VEX, error)
	// VEXStatement returns one; ok is false if there is none.
	VEXStatement(ctx context.Context, id string) (VEX, bool, error)
}
