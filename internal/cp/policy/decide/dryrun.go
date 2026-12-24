package decide

import (
	"context"
	"fmt"
	"slices"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Users is the part of the ledger a dry run reads.
type Users interface {
	PackageUsers(ctx context.Context, pkg, version string, p ledger.Page) ([]ledger.Use, string, error)
}

// projectsPerChange caps the projects listed for one changed version.
const projectsPerChange = 20

// DryRun evaluates every catalog version under the policies in force and
// under them with candidate in place of its namesake, and returns the
// versions whose state or shadow state would change, with the projects
// that used each recently. Nothing is recorded.
func (d *Decider) DryRun(ctx context.Context, candidate policy.Document, users Users) (policy.DryRun, error) {
	ps, err := d.opts.Store.Policies(ctx)
	if err != nil {
		return policy.DryRun{}, err //nolint:wrapcheck // Says what failed.
	}
	before, err := compileAll(ps)
	if err != nil {
		return policy.DryRun{}, err
	}
	ps = slices.DeleteFunc(ps, func(p policy.Policy) bool { return p.Name == candidate.Name })
	ps = append(ps, policy.Policy{Name: candidate.Name, FailMode: candidate.FailMode, Rules: candidate.Rules})
	after, err := compileAll(ps)
	if err != nil {
		return policy.DryRun{}, err
	}
	out := policy.DryRun{Policy: candidate.Name, Changes: []policy.Change{}}
	var cursor int64
	for {
		vs, err := d.opts.Catalog.VersionsAfter(ctx, cursor, page)
		if err != nil {
			return policy.DryRun{}, err //nolint:wrapcheck // Says what failed.
		}
		if len(vs) == 0 {
			break
		}
		out.Versions += len(vs)
		facts, err := d.facts(ctx, vs)
		if err != nil {
			return policy.DryRun{}, err
		}
		for i, v := range vs {
			b, a := rules.Decide(before, rules.StageContinuous, facts[i]), rules.Decide(after, rules.StageContinuous, facts[i])
			if b.State == a.State && b.Shadow == a.Shadow {
				continue
			}
			out.Total++
			if len(out.Changes) < policy.MaxDryRunChanges {
				out.Changes = append(out.Changes, policy.Change{
					VersionID: v.ID, Package: v.Package, Version: v.Version, PURL: facts[i].Version.PURL, Before: b, After: a,
				})
			}
		}
		cursor = vs[len(vs)-1].ID
	}
	out.Truncated = out.Total > len(out.Changes)
	return out, d.withProjects(ctx, users, out.Changes)
}

func compileAll(ps []policy.Policy) ([]*rules.Compiled, error) {
	var out []*rules.Compiled
	for _, p := range ps {
		for _, r := range p.Rules {
			c, err := rules.Compile(r)
			if err != nil {
				return nil, fmt.Errorf("policy %s: %w", p.Name, err)
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// withProjects fills in the projects that used each changed version in
// the last UsageWindow.
func (d *Decider) withProjects(ctx context.Context, users Users, changes []policy.Change) error {
	if users == nil {
		return nil
	}
	since := d.opts.Clock.Now().Add(-policy.UsageWindow)
	for i := range changes {
		uses, _, err := users.PackageUsers(ctx, changes[i].Package, changes[i].Version, ledger.Page{Limit: projectsPerChange})
		if err != nil {
			return fmt.Errorf("dry run: projects using %s: %w", changes[i].PURL, err)
		}
		projects := []string{}
		for _, u := range uses {
			if !u.LastSeen.Before(since) {
				projects = append(projects, u.Project)
			}
		}
		changes[i].Projects = projects
	}
	return nil
}
