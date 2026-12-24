package api

import (
	"context"
	"fmt"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/policy"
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
