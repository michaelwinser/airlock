// Package rules is the policy rule language both planes evaluate (DESIGN
// §7.2, §7.4, ADR-0005): CEL expressions over a declared set of facts
// about one package version. The control plane compiles rules when a
// policy is applied and evaluates them for every catalog version; the
// edge compiles the same source from its snapshot and evaluates it at
// admission, for versions the control plane has not decided yet.
//
// Rules are type-checked against Facts, so a misspelled field or a type
// error is refused when the policy is applied rather than found when a
// package is fetched. Evaluation has a cost limit, so no rule can stall a
// request.
package rules

import (
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/ext"
)

// Effects, modes and stages a rule can have.
const (
	EffectDeny    = "deny"
	EffectRequire = "require"

	ModeEnforce = "enforce"
	ModeMonitor = "monitor"

	StageAdmission  = "admission"  // at the edge, when a version is first fetched
	StageContinuous = "continuous" // in the control plane, whenever facts change
)

// Package is what a rule knows about a package (pkg).
type Package struct {
	PURL       string `cel:"purl"` // versionless package URL
	Ecosystem  string `cel:"ecosystem"`
	Name       string `cel:"name"`
	FirstParty bool   `cel:"firstParty"`
}

// Version is what a rule knows about the version (version).
type Version struct {
	Version string `cel:"version"`
	PURL    string `cel:"purl"`
	// Published is when the registry published the version, from release
	// data (DESIGN §7.5); the zero time while unknown, and always at
	// admission, where the edge does not know it. Rules see the zero time
	// as CEL's, 1970-01-01T00:00:00Z.
	Published time.Time `cel:"published"`
}

// Advisory is one advisory that affects the version (advisories).
type Advisory struct {
	ID        string   `cel:"id"`
	Aliases   []string `cel:"aliases"`
	Severity  string   `cel:"severity"` // critical, high, medium, low or unknown
	CVSS      float64  `cel:"cvss"`     // highest base score; 0 if none is given
	Withdrawn bool     `cel:"withdrawn"`
	// VEX is the status of the VEX statement in force for the
	// vulnerability in this version (not_affected, affected, fixed or
	// under_investigation), or empty. Always empty at admission. Nothing
	// is relaxed unless a rule tests it.
	VEX string `cel:"vex"`
}

// Facts are everything a rule can test.
type Facts struct {
	Package    Package
	Version    Version
	Advisories []Advisory
	Now        time.Time
	// Scans is the latest verdict of each artifact scanner on the
	// version, by scanner name, for scan rules; rules' when cannot see it.
	// Admission leaves it empty: there, scanners run themselves.
	Scans map[string]Scanned
}

// Scanned is a scanner's latest verdict on a version.
type Scanned struct {
	Outcome string // pass, fail or error
	At      time.Time
}

// Scan outcomes.
const (
	ScanPass  = "pass"
	ScanFail  = "fail"
	ScanError = "error"
)

// costLimit bounds one evaluation. A rule over a few hundred advisories
// stays far below it.
const costLimit = 100_000

// environment is the CEL environment rules compile in, built once.
var environment = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(
		ext.NativeTypes(reflect.TypeFor[Package](), reflect.TypeFor[Version](), reflect.TypeFor[Advisory](), ext.ParseStructTags(true)),
		cel.Variable("pkg", cel.ObjectType("rules.Package")),
		cel.Variable("version", cel.ObjectType("rules.Version")),
		cel.Variable("advisories", cel.ListType(cel.ObjectType("rules.Advisory"))),
		cel.Variable("now", cel.TimestampType),
		ext.Strings(),
	)
})

// Rule is a rule as policies and snapshots carry it.
type Rule struct {
	ID     string   `json:"id"` // policy name, "/", rule name
	When   string   `json:"when"`
	Effect string   `json:"effect"`
	Mode   string   `json:"mode"`
	Stages []string `json:"stages"`
	// Age is a require rule's minimum age (cooldown); zero for a deny.
	Age Duration `json:"age,omitempty"`
	// Approval is set for a rule that requires approval: a version it
	// matches is pending until approved (DESIGN §7.5). Snapshots carry
	// such a rule with effect deny, so an edge from before M6, which does
	// not know approvals, refuses what it matches (ARCH-FAIL-2).
	Approval *Approval `json:"approval,omitempty"`
	// Scan is set for a rule that requires a scan (DESIGN §7.6): a failing
	// verdict from the scanner denies what it matches; a pass, or no
	// verdict yet, leaves it as the other rules decide. Snapshots carry it
	// as a require rule without an age, which edges before M7 ignore: the
	// denials it makes reach them as decisions.
	Scan *Scan `json:"scan,omitempty"`
}

// Scan is what a scan rule asks for.
type Scan struct {
	Scanner string `json:"scanner"`
	// ValidFor is how long a passing verdict counts; zero for ever. A
	// version whose pass is older is scanned again.
	ValidFor Duration `json:"valid_for,omitempty"`
}

// Approval is what an approval rule asks for.
type Approval struct {
	// Group names who should approve: a signed-in person needs the role
	// approver:<group> (or admin) to decide (ADR-0020). The admin token
	// may decide any request.
	Group string `json:"group,omitempty"`
}

// Requires reports whether the rule makes what it matches pending.
func (r Rule) Requires() bool { return r.Approval != nil }

// Scans reports whether the rule requires a scan.
func (r Rule) Scans() bool { return r.Scan != nil }

// Refuses reports whether the rule makes what it matches denied.
func (r Rule) Refuses() bool { return r.Effect == EffectDeny && r.Approval == nil }

// In reports whether the rule applies at stage.
func (r Rule) In(stage string) bool { return slices.Contains(r.Stages, stage) }

// Compiled is a rule ready to evaluate.
type Compiled struct {
	Rule
	prg cel.Program
	err error // set for a rule that did not compile: it never evaluates
}

// Broken stands for a rule that did not compile where it must be
// enforced, such as at an edge older than the control plane that sent it:
// every evaluation fails with err, so Decide counts it as matched and an
// enforce rule refuses rather than admits (ARCH-FAIL-2).
func Broken(r Rule, err error) *Compiled { return &Compiled{Rule: r, err: err} }

// CompileAll compiles rules, standing in Broken for any that do not
// compile, and returns the errors of those.
func CompileAll(rs []Rule) ([]*Compiled, []error) {
	out := make([]*Compiled, 0, len(rs))
	var errs []error
	for _, r := range rs {
		c, err := Compile(r)
		if err != nil {
			c = Broken(r, err)
			errs = append(errs, err)
		}
		out = append(out, c)
	}
	return out, errs
}

// ErrRule marks a rule that does not compile or does not evaluate.
var ErrRule = errors.New("rule")

// Compile type-checks a rule. An empty When is true.
func Compile(r Rule) (*Compiled, error) {
	src := r.When
	if strings.TrimSpace(src) == "" {
		src = "true"
	}
	env, err := environment()
	if err != nil {
		return nil, fmt.Errorf("%w environment: %w", ErrRule, err)
	}
	ast, iss := env.Compile(src)
	if iss.Err() != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrRule, r.ID, iss.Err())
	}
	if ast.OutputType() != types.BoolType {
		return nil, fmt.Errorf("%w %s: when is %s, not bool", ErrRule, r.ID, ast.OutputType())
	}
	prg, err := env.Program(ast, cel.CostLimit(costLimit), cel.EvalOptions(cel.OptPartialEval))
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrRule, r.ID, err)
	}
	return &Compiled{Rule: r, prg: prg}, nil
}

// Match evaluates the rule against facts.
func (c *Compiled) Match(f Facts) (bool, error) {
	if c.err != nil {
		return false, c.err
	}
	advisories := f.Advisories
	if advisories == nil {
		advisories = []Advisory{}
	}
	out, _, err := c.prg.Eval(map[string]any{
		"pkg": f.Package, "version": f.Version, "advisories": advisories, "now": f.Now,
	})
	if err != nil {
		return false, fmt.Errorf("%w %s: %w", ErrRule, c.ID, err)
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("%w %s: evaluated to %v, not bool", ErrRule, c.ID, out)
	}
	return b, nil
}

// ForEcosystem evaluates a rule that may depend only on pkg.ecosystem,
// as a cooldown (age) rule must, since the engine applies cooldown per
// ecosystem. pkg.firstParty is false: there are no first-party packages
// until M8, which will render cooldown per namespace. It returns an error
// if the outcome depends on any other fact.
func (c *Compiled) ForEcosystem(ecosystem string) (bool, error) {
	if c.err != nil {
		return false, c.err
	}
	vars, err := cel.PartialVars(
		map[string]any{"pkg": Package{Ecosystem: ecosystem}},
		cel.AttributePattern("pkg").QualString("purl"),
		cel.AttributePattern("pkg").QualString("name"),
		cel.AttributePattern("version"),
		cel.AttributePattern("advisories"),
		cel.AttributePattern("now"),
	)
	if err != nil {
		return false, fmt.Errorf("%w %s: %w", ErrRule, c.ID, err)
	}
	out, _, err := c.prg.Eval(vars)
	if err != nil {
		return false, fmt.Errorf("%w %s: %w", ErrRule, c.ID, err)
	}
	if types.IsUnknown(out) {
		return false, fmt.Errorf("%w %s: an age rule's when may test only pkg.ecosystem, since cooldown applies per ecosystem", ErrRule, c.ID)
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("%w %s: evaluated to %v, not bool", ErrRule, c.ID, out)
	}
	return b, nil
}

// Duration is a time.Duration that encodes as Go duration text ("72h").
type Duration time.Duration

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler. It accepts Go
// durations and whole days ("3d").
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// ParseDuration parses a Go duration, or a whole number of days such as
// "3d".
func ParseDuration(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n int
		if _, err := fmt.Sscanf(days, "%d", &n); err != nil || fmt.Sprint(n) != days || n < 0 {
			return 0, fmt.Errorf("duration %q: want a number of days such as 3d, or a duration such as 72h", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("duration %q: want a number of days such as 3d, or a duration such as 72h", s)
	}
	return v, nil
}

// FactsOf returns the package and version facts of a version, from its
// versionless package URL (pkg:<type>/<name>) and version.
func FactsOf(pkg, version string) (Package, Version) {
	p := Package{PURL: pkg}
	if rest, ok := strings.CutPrefix(pkg, "pkg:"); ok {
		eco, name, _ := strings.Cut(rest, "/")
		p.Ecosystem = eco
		if n, err := url.PathUnescape(name); err == nil {
			p.Name = n
		} else {
			p.Name = name
		}
	}
	return p, Version{Version: version, PURL: pkg + "@" + version}
}
