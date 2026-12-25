package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// ListPolicies implements gen.StrictServerInterface.
func (s *server) ListPolicies(ctx context.Context, _ gen.ListPoliciesRequestObject) (gen.ListPoliciesResponseObject, error) {
	ps, err := s.policy.Policies(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.PolicyList{Policies: make([]gen.Policy, 0, len(ps))}
	for _, p := range ps {
		out.Policies = append(out.Policies, policyOut(p))
	}
	return gen.ListPolicies200JSONResponse(out), nil
}

// GetPolicy implements gen.StrictServerInterface.
func (s *server) GetPolicy(ctx context.Context, req gen.GetPolicyRequestObject) (gen.GetPolicyResponseObject, error) {
	p, err := s.policy.Policy(ctx, req.Name)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetPolicy200JSONResponse(policyOut(p)), nil
}

// ApplyPolicy implements gen.StrictServerInterface.
func (s *server) ApplyPolicy(ctx context.Context, req gen.ApplyPolicyRequestObject) (gen.ApplyPolicyResponseObject, error) {
	doc, err := policy.ParseDocument(req.Name, req.Body.Source)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	p, changed, err := s.policy.Apply(ctx, actor(ctx), doc)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.ApplyPolicy200JSONResponse{Policy: policyOut(p), Changed: changed}, nil
}

// DryRunPolicy implements gen.StrictServerInterface.
func (s *server) DryRunPolicy(ctx context.Context, req gen.DryRunPolicyRequestObject) (gen.DryRunPolicyResponseObject, error) {
	if s.dryRun == nil {
		return nil, errors.New("dry run is not configured")
	}
	doc, err := policy.ParseDocument(req.Body.Name, req.Body.Source)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	r, err := s.dryRun.DryRun(ctx, doc)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := gen.PolicyDryRun{Policy: r.Policy, Versions: r.Versions, Total: r.Total, Truncated: r.Truncated, Changes: make([]gen.PolicyChange, 0, len(r.Changes))}
	for _, c := range r.Changes {
		projects := c.Projects
		if projects == nil {
			projects = []string{}
		}
		out.Changes = append(out.Changes, gen.PolicyChange{Purl: c.PURL, Before: outcomeOut(c.Before), After: outcomeOut(c.After), Projects: projects})
	}
	return gen.DryRunPolicy200JSONResponse(out), nil
}

func outcomeOut(o rules.Outcome) gen.Outcome {
	return gen.Outcome{State: gen.OutcomeState(o.State), ShadowState: gen.OutcomeShadowState(o.Shadow), Matches: matchesOut(o.Matches)}
}

// DeletePolicy implements gen.StrictServerInterface.
func (s *server) DeletePolicy(ctx context.Context, req gen.DeletePolicyRequestObject) (gen.DeletePolicyResponseObject, error) {
	if err := s.policy.Delete(ctx, actor(ctx), req.Name); err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.DeletePolicy204Response{}, nil
}

func policyOut(p policy.Policy) gen.Policy {
	out := gen.Policy{
		Name: p.Name, Revision: p.Revision, Source: p.Source, FailMode: gen.PolicyFailMode(p.FailMode),
		AppliedBy: p.AppliedBy, AppliedAt: p.AppliedAt, Rules: make([]gen.Rule, 0, len(p.Rules)),
	}
	for _, r := range p.Rules {
		g := gen.Rule{Id: r.ID, When: r.When, Effect: gen.RuleEffect(r.Effect), Mode: gen.RuleMode(r.Mode)}
		for _, st := range r.Stages {
			g.Stages = append(g.Stages, gen.RuleStages(st))
		}
		if r.Age > 0 {
			a := time.Duration(r.Age).String()
			g.Age = &a
		}
		if r.Approval != nil {
			g.Approval = &gen.RuleApproval{}
			if r.Approval.Group != "" {
				g.Approval.Group = &r.Approval.Group
			}
		}
		if r.Scan != nil {
			g.Scan = &gen.RuleScan{Scanner: r.Scan.Scanner}
			if r.Scan.ValidFor > 0 {
				v := time.Duration(r.Scan.ValidFor).String()
				g.Scan.ValidFor = &v
			}
		}
		out.Rules = append(out.Rules, g)
	}
	return out
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// GetDecision implements gen.StrictServerInterface.
func (s *server) GetDecision(ctx context.Context, req gen.GetDecisionRequestObject) (gen.GetDecisionResponseObject, error) {
	d, events, err := s.policy.Decision(ctx, req.Decision)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetDecision200JSONResponse(decisionOut(d, events)), nil
}

// GetPackageDecision implements gen.StrictServerInterface.
func (s *server) GetPackageDecision(ctx context.Context, req gen.GetPackageDecisionRequestObject) (gen.GetPackageDecisionResponseObject, error) {
	pkg, version, err := splitPURL(req.Purl)
	if err != nil {
		return nil, err
	}
	if version == "" {
		return nil, &badRequest{fmt.Errorf("%q has no version: decisions are per version, such as %s@1.0.0", req.Purl, pkg)}
	}
	d, events, err := s.policy.DecisionFor(ctx, pkg+"@"+version)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetPackageDecision200JSONResponse(decisionOut(d, events)), nil
}

// GetPackageWhy implements gen.StrictServerInterface.
func (s *server) GetPackageWhy(ctx context.Context, req gen.GetPackageWhyRequestObject) (gen.GetPackageWhyResponseObject, error) {
	pkg, version, err := splitPURL(req.Purl)
	if err != nil {
		return nil, err
	}
	if version == "" {
		return nil, &badRequest{fmt.Errorf("%q has no version: why is per version, such as %s@1.0.0", req.Purl, pkg)}
	}
	w, err := s.policy.Why(ctx, pkg+"@"+version)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	out := whyOut(w)
	if s.catalog != nil {
		vs, err := s.catalog.VersionsOf(ctx, pkg, version)
		if err != nil {
			return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
		}
		if len(vs) == 1 && !vs[0].PublishedAt.IsZero() {
			out.PublishedAt = &vs[0].PublishedAt
		}
	}
	cooldownOut(&out, w)
	return gen.GetPackageWhy200JSONResponse(out), nil
}

// cooldownOut says when the version leaves cooldown, as the engine
// applies it: the longest enforce age rule for its ecosystem, from its
// publish time, unless an approval or a waiver of an age rule lifts it.
func cooldownOut(out *gen.Why, w policy.Why) {
	var age time.Duration
	ageRule := map[string]bool{}
	for _, a := range w.Cooldown {
		ageRule[a.Rule] = true
		if a.Mode == rules.ModeEnforce {
			age = max(age, a.Age)
		}
	}
	switch {
	case age == 0:
	case w.Exempt.Approved:
		out.CooldownLifted = ptr(gen.WhyCooldownLiftedApproved)
	case slices.ContainsFunc(w.Exempt.Waived, func(r string) bool { return ageRule[r] }):
		out.CooldownLifted = ptr(gen.WhyCooldownLiftedWaived)
	case out.PublishedAt != nil:
		out.CooldownUntil = ptr(out.PublishedAt.Add(age))
	}
}

func ptr[T any](v T) *T { return &v }

func whyOut(w policy.Why) gen.Why {
	out := gen.Why{Purl: w.PURL, History: []gen.DecisionEvent{}, Cooldown: make([]gen.AgeRule, 0, len(w.Cooldown))}
	if w.Decision != nil {
		d := decisionOut(*w.Decision, w.History)
		out.Decision, out.History = &d.Decision, d.History
	}
	if w.Revision > 0 {
		out.Snapshot = &gen.SnapshotRef{Revision: w.Revision, IssuedAt: w.RevisionAt}
	}
	for _, a := range w.Cooldown {
		out.Cooldown = append(out.Cooldown, gen.AgeRule{Rule: a.Rule, Mode: gen.AgeRuleMode(a.Mode), Age: a.Age.String()})
	}
	if len(w.Scans) > 0 {
		scans := make([]gen.ScanVerdict, len(w.Scans))
		for i, v := range w.Scans {
			scans[i] = scanOut(v)
		}
		out.Scans = &scans
	}
	if len(w.Rescans) > 0 {
		rs := make([]gen.Rescan, len(w.Rescans))
		for i, r := range w.Rescans {
			rs[i] = gen.Rescan{Scanner: r.Scanner, Rule: r.Rule, RequestedAt: r.RequestedAt}
		}
		out.Rescans = &rs
	}
	return out
}

func scanOut(v policy.ScanVerdict) gen.ScanVerdict {
	out := gen.ScanVerdict{
		Id: v.ID, Purl: v.PURL, Scanner: v.Scanner, Outcome: gen.ScanVerdictOutcome(v.Outcome), Reason: v.Reason,
		Findings: make([]gen.ScanFinding, len(v.Findings)), EdgeId: v.EdgeID, At: v.At, Filename: opt(v.Filename),
	}
	for i, f := range v.Findings {
		out.Findings[i] = gen.ScanFinding{Severity: opt(f.Severity), Title: opt(f.Title), Description: opt(f.Description)}
	}
	return out
}

// ScanWebhookEvent encodes a scan.verdict webhook body.
func ScanWebhookEvent(id string, v policy.ScanVerdict) ([]byte, error) {
	sv := scanOut(v)
	b, err := json.Marshal(gen.WebhookEvent{Id: id, Type: gen.WebhookEventTypeScanVerdict, OccurredAt: v.At.UTC(), Scan: &sv})
	if err != nil {
		return nil, fmt.Errorf("encode webhook event: %w", err)
	}
	return b, nil
}

func decisionOut(d policy.Decision, events []policy.DecisionEvent) gen.DecisionDetail {
	out := gen.DecisionDetail{
		Decision: gen.Decision{
			Id: d.ID, Purl: d.PURL, State: gen.DecisionState(d.State), ShadowState: gen.DecisionShadowState(d.Shadow),
			Matches: matchesOut(d.Matches), CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
		},
		History: make([]gen.DecisionEvent, 0, len(events)),
	}
	for _, e := range events {
		g := gen.DecisionEvent{
			ToState: gen.DecisionEventToState(e.ToState), ToShadowState: gen.DecisionEventToShadowState(e.ToShadow),
			Matches: matchesOut(e.Matches), Cause: e.Cause, At: e.At,
		}
		if e.FromState != "" {
			from, shadow := gen.DecisionEventFromState(e.FromState), gen.DecisionEventFromShadowState(e.FromShadow)
			g.FromState, g.FromShadowState = &from, &shadow
		}
		out.History = append(out.History, g)
	}
	return out
}

func matchesOut(ms []rules.Match) []gen.RuleMatch {
	out := make([]gen.RuleMatch, 0, len(ms))
	for _, m := range ms {
		g := gen.RuleMatch{Rule: m.Rule, Mode: gen.RuleMatchMode(m.Mode), Effect: gen.RuleMatchEffect(m.Effect), Evidence: m.Evidence}
		if g.Evidence == nil {
			g.Evidence = []string{}
		}
		if m.Error != "" {
			g.Error = &m.Error
		}
		if m.Satisfied != "" {
			sat := gen.RuleMatchSatisfied(m.Satisfied)
			g.Satisfied = &sat
		}
		out = append(out, g)
	}
	return out
}
