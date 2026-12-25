package policy

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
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
		if sc, ok := yr.Require["scan"]; ok {
			r.Scan, errs = scanRequirement(sc, len(yr.Require), label, errs)
			break
		}
		r.Age, r.Approval, errs = require(yr.Require, label, errs)
	default:
		bad("effect is %q; want deny or require", r.Effect)
	}
	if err := compiles(r); err != nil {
		errs = append(errs, err)
	}
	return r, errs
}

// compiles checks that a rule compiles and, for an age rule, that it
// depends on nothing but the ecosystem.
func compiles(r rules.Rule) error {
	c, err := rules.Compile(r)
	if err != nil {
		return err //nolint:wrapcheck // Names the rule.
	}
	if r.Effect != rules.EffectRequire || r.Age <= 0 {
		return nil
	}
	for _, eco := range Ecosystems {
		if _, err := c.ForEcosystem(eco); err != nil {
			return err //nolint:wrapcheck // Names the rule.
		}
	}
	return nil
}

// require reads a require block: age (cooldown) or approval, not both.
func require(req map[string]any, label string, errs []error) (rules.Duration, *rules.Approval, []error) {
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("rule %s: "+format, append([]any{label}, args...)...))
	}
	keys := make([]string, 0, len(req))
	for k := range req {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		switch k {
		case "age", "approval":
		case "provenance":
			bad("require.provenance comes with first-party packages in M8")
		default:
			bad("require.%s is not a requirement; want age, approval or scan", k)
		}
	}
	_, hasAge := req["age"]
	a, hasApproval := req["approval"]
	switch {
	case hasAge && hasApproval:
		bad("require has age and approval; put each in its own rule")
	case hasApproval:
		ap, err := approval(a)
		if err != nil {
			bad("require.approval: %v", err)
		}
		return 0, ap, errs
	case !hasAge:
		bad("effect require needs require.age, such as 72h or 3d, or require.approval")
		return 0, nil, errs
	}
	s, ok := req["age"].(string)
	if !ok {
		bad("require.age: want a duration such as 72h or 3d")
		return 0, nil, errs
	}
	v, err := rules.ParseDuration(s)
	switch {
	case err != nil:
		bad("require.age: %v", err)
	case v <= 0 || v > 365*24*time.Hour:
		bad("require.age is %s; want more than 0 and at most 365d", s)
	}
	return rules.Duration(v), nil, errs
}

// scanRequirement reads require.scan: {scanner: <name>, valid_for:
// <duration>}, alone in its require block (n keys).
func scanRequirement(v any, n int, label string, errs []error) (*rules.Scan, []error) {
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("rule %s: "+format, append([]any{label}, args...)...))
	}
	if n > 1 {
		bad("require has scan and another requirement; put each in its own rule")
	}
	m, ok := v.(map[string]any)
	if !ok {
		bad("require.scan: want {scanner: <name>, valid_for: <duration>}")
		return nil, errs
	}
	sc := &rules.Scan{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		switch k {
		case "scanner":
			name, ok := m[k].(string)
			if !ok || !ValidName(name) {
				bad("require.scan.scanner: name a scanner of the edges' admission.scanners (lower-case letters, digits and dashes)")
			}
			sc.Scanner = name
		case "valid_for":
			d, ok := m[k].(string)
			v, err := rules.ParseDuration(d)
			if !ok || err != nil || v < time.Minute || v > 365*24*time.Hour {
				bad("require.scan.valid_for: want a duration from 1m to 365d, such as 30d")
			}
			sc.ValidFor = rules.Duration(v)
		default:
			bad("require.scan.%s: want scanner and valid_for", k)
		}
	}
	if sc.Scanner == "" && !slices.Contains(slices.Collect(maps.Keys(m)), "scanner") {
		bad("require.scan needs scanner")
	}
	return sc, errs
}

// approval reads require.approval: {} or {group: <name>}.
func approval(v any) (*rules.Approval, error) {
	if v == nil {
		return &rules.Approval{}, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("want {} or {group: <name>}")
	}
	ap := &rules.Approval{}
	for k, x := range m {
		if k != "group" {
			return nil, fmt.Errorf("%s: want only group", k)
		}
		g, ok := x.(string)
		if !ok || !ValidName(g) {
			return nil, errors.New("group: use lower-case letters, digits and dashes")
		}
		ap.Group = g
	}
	return ap, nil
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
