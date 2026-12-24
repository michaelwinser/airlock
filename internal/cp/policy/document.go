package policy

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Fail modes: what admission does with a version the control plane has
// not decided while the edge cannot reach it (DESIGN §7.4).
const (
	FailClosed = "closed"
	FailOpen   = "open"
)

// Ecosystems are the package URL types policy applies to: the day-one
// ecosystems (PRD §12, D3).
var Ecosystems = []string{"cargo", "gem", "golang", "npm", "pypi"}

// Document is a compiled policy document.
type Document struct {
	Name     string
	Source   string // the YAML as applied
	FailMode string
	Rules    []rules.Rule // in document order; IDs are "<name>/<rule>"
}

// ErrInvalid marks a policy document that does not parse or compile. The
// error is an *InvalidError, listing every problem.
var ErrInvalid = errors.New("invalid policy")

var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidName reports whether name can name a policy or a rule.
func ValidName(name string) bool { return namePattern.MatchString(name) }

type yamlDoc struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Scope    map[string]any `yaml:"scope"`
		FailMode string         `yaml:"failMode"`
		Rules    []yamlRule     `yaml:"rules"`
	} `yaml:"spec"`
}

type yamlRule struct {
	Name    string         `yaml:"name"`
	When    string         `yaml:"when"`
	Effect  string         `yaml:"effect"`
	Require map[string]any `yaml:"require"`
	Mode    string         `yaml:"mode"`
	Stage   stages         `yaml:"stage"`
}

// stages accepts a single stage or a list.
type stages []string

func (s *stages) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*s = stages{n.Value}
		return nil
	}
	var l []string
	if err := n.Decode(&l); err != nil {
		return fmt.Errorf("stage: want admission, continuous or a list of them: %w", err)
	}
	*s = l
	return nil
}

// ParseDocument parses and compiles a policy document applied under name
// (DESIGN §7.1, §7.4). A rule without a mode is monitor (ARCH-POL-3); one
// without a stage applies at both. The error is an *InvalidError listing
// every problem found.
func ParseDocument(name, source string) (Document, error) {
	if !ValidName(name) {
		return Document{}, invalid(fmt.Errorf("name %q: use lower-case letters, digits and dashes", name))
	}
	var y yamlDoc
	dec := yaml.NewDecoder(bytes.NewReader([]byte(source)))
	dec.KnownFields(true)
	if err := dec.Decode(&y); err != nil {
		return Document{}, invalid(err)
	}
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if y.APIVersion != "airlock/v1" {
		bad("apiVersion is %q; want airlock/v1", y.APIVersion)
	}
	if y.Kind != "Policy" {
		bad("kind is %q; want Policy", y.Kind)
	}
	if y.Metadata.Name != "" && y.Metadata.Name != name {
		bad("metadata.name is %q but the policy is applied as %q", y.Metadata.Name, name)
	}
	for k := range y.Spec.Scope {
		if k != "org" {
			bad("spec.scope.%s: policy is org-wide until M11 (ADR-0012); use scope: {org: <name>} or leave it out", k)
		}
	}
	doc := Document{Name: name, Source: source, FailMode: y.Spec.FailMode}
	switch doc.FailMode {
	case "":
		doc.FailMode = FailClosed
	case FailClosed, FailOpen:
	default:
		bad("spec.failMode is %q; want closed or open", doc.FailMode)
	}
	seen := map[string]bool{}
	for i, yr := range y.Spec.Rules {
		r, rerrs := rule(name, i, yr)
		if seen[yr.Name] && yr.Name != "" {
			rerrs = append(rerrs, fmt.Errorf("rule %s: the name is used twice", yr.Name))
		}
		seen[yr.Name] = true
		errs = append(errs, rerrs...)
		doc.Rules = append(doc.Rules, r)
	}
	if len(errs) > 0 {
		return Document{}, invalid(errs...)
	}
	return doc, nil
}

// rule checks and compiles one rule.
func rule(policy string, i int, yr yamlRule) (rules.Rule, []error) {
	label := yr.Name
	if label == "" {
		label = fmt.Sprintf("#%d", i+1)
	}
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("rule %s: "+format, append([]any{label}, args...)...))
	}
	if !ValidName(yr.Name) {
		bad("name %q: use lower-case letters, digits and dashes", yr.Name)
	}
	r := rules.Rule{ID: policy + "/" + yr.Name, When: yr.When, Effect: yr.Effect, Mode: yr.Mode, Stages: yr.Stage}
	if r.Mode == "" {
		r.Mode = rules.ModeMonitor
	}
	if r.Mode != rules.ModeEnforce && r.Mode != rules.ModeMonitor {
		bad("mode is %q; want enforce or monitor", r.Mode)
	}
	if len(r.Stages) == 0 {
		r.Stages = []string{rules.StageAdmission, rules.StageContinuous}
	}
	for _, s := range r.Stages {
		if s != rules.StageAdmission && s != rules.StageContinuous {
			bad("stage %q; want admission or continuous", s)
		}
	}
	switch r.Effect {
	case rules.EffectDeny:
		if yr.Require != nil {
			bad("require is only for effect: require")
		}
	case rules.EffectRequire:
		r.Age, errs = age(yr.Require, label, errs)
	default:
		bad("effect is %q; want deny or require", r.Effect)
	}
	c, err := rules.Compile(r)
	if err != nil {
		return r, append(errs, err)
	}
	if r.Effect == rules.EffectRequire {
		for _, eco := range Ecosystems {
			if _, err := c.ForEcosystem(eco); err != nil {
				return r, append(errs, err)
			}
		}
	}
	return r, errs
}

// age reads a require block, which in M4 can hold only age.
func age(req map[string]any, label string, errs []error) (rules.Duration, []error) {
	var d rules.Duration
	keys := make([]string, 0, len(req))
	for k := range req {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if k == "age" {
			continue
		}
		errs = append(errs, fmt.Errorf("rule %s: require.%s comes with approvals and evaluators in M6; M4 supports require.age", label, k))
	}
	s, ok := req["age"].(string)
	if !ok {
		return d, append(errs, fmt.Errorf("rule %s: effect require needs require.age, such as 72h or 3d", label))
	}
	v, err := rules.ParseDuration(s)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("rule %s: require.age: %w", label, err))
	case v <= 0 || v > 365*24*time.Hour:
		errs = append(errs, fmt.Errorf("rule %s: require.age is %s; want more than 0 and at most 365d", label, s))
	}
	return rules.Duration(v), errs
}

// InvalidError is a policy document's problems. It is ErrInvalid.
type InvalidError struct{ Problems []string }

func (e *InvalidError) Error() string {
	return ErrInvalid.Error() + ": " + strings.Join(e.Problems, "; ")
}

// Is makes errors.Is(err, ErrInvalid) true.
func (e *InvalidError) Is(target error) bool { return target == ErrInvalid }

func invalid(errs ...error) error {
	e := &InvalidError{}
	for _, err := range errs {
		e.Problems = append(e.Problems, err.Error())
	}
	return e
}
