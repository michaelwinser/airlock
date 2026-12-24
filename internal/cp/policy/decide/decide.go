// Package decide computes the policy module's decisions (DESIGN §7.3,
// §7.4): it evaluates the continuous-stage rules of every policy in force
// against each catalog version's facts and records the outcome. It runs
// as jobs: for some versions when their facts change (a new version, or
// matching changed its findings), and for all versions when a policy is
// applied or deleted.
//
// Failure behavior (ARCH-FAIL-1): it calls nothing outside the control
// plane. A job that fails is retried by the queue; until it succeeds the
// previous decisions stand.
package decide

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Job kinds.
const (
	KindVersions = "policy.decide"     // payload: Payload
	KindAll      = "policy.decide_all" // key "all"; payload: Payload without versions
	KindWaivers  = "policy.waivers"    // every minute: warns of waivers about to expire, and ends expired ones
)

// WaiverSweep is how often waivers are checked for expiry.
const WaiverSweep = time.Minute

// Causes, as decision events record them.
const (
	CausePolicy     = "policy changed"
	CauseNewVersion = "new version"
	CauseFindings   = "advisories changed"
	CauseVEX        = "vex statement" // added or revoked
	CauseAdmission  = "admission"
	CauseStartup    = "control plane started"
	CauseRelease    = "release data"
	CauseApproval   = "approval" // an approver approved or denied the version
	CauseScan       = "scan verdict"
	CauseScanAged   = "scan verdict aged" // a pass outlived a scan rule's valid_for
)

// page is how many versions one transaction decides.
const page = 500

// Payload says which versions to decide and why.
type Payload struct {
	VersionIDs []int64 `json:"version_ids,omitempty"`
	Cause      string  `json:"cause"`
}

// Catalog is what deciding needs of the catalog module.
type Catalog interface {
	Versions(ctx context.Context, ids []int64) ([]catalog.Version, error)
	VersionsAfter(ctx context.Context, after int64, limit int) ([]catalog.Version, error)
	ArtifactPaths(ctx context.Context, ids []int64) (map[int64]catalog.Artifact, error)
}

// Advisories is what deciding needs of the vuln module: the advisories of
// each version's open findings. Nil when the vuln module is off.
type Advisories interface {
	OpenAdvisories(ctx context.Context, versionIDs []int64) (map[int64][]rules.Advisory, error)
}

// Store is what deciding needs of the policy store.
type Store interface {
	Policies(ctx context.Context) ([]policy.Policy, error)
	Record(ctx context.Context, verdicts []policy.Verdict, cause string) (int, error)
	// Exemptions returns what approvers and waivers say about versions,
	// given by ID with their versioned package URLs.
	Exemptions(ctx context.Context, versions map[int64]string) (map[int64]rules.Exemption, error)
	// SweepWaivers warns of waivers about to expire and ends expired
	// ones, returning how many it changed.
	SweepWaivers(ctx context.Context) (int, error)
	// LatestScans returns each scanner's latest verdict on versions, by
	// versioned package URL and scanner.
	LatestScans(ctx context.Context, purls []string) (map[string]map[string]rules.Scanned, error)
}

// Options are a Decider's dependencies.
type Options struct {
	Store      Store
	Catalog    Catalog
	Advisories Advisories // may be nil
	Queue      *jobs.Queue
	DB         jobs.DB // what jobs are enqueued on outside a caller's transaction
	Clock      clock.Clock
	Log        *slog.Logger
}

// Decider runs the decision jobs.
type Decider struct{ opts Options }

// New returns a Decider.
func New(opts Options) *Decider { return &Decider{opts: opts} }

// Kinds are the job kinds the Decider handles.
func (d *Decider) Kinds() []jobs.Kind {
	return []jobs.Kind{
		{Name: KindVersions, Timeout: 5 * time.Minute, MaxAttempts: 5, Backoff: 30 * time.Second, Handle: d.versionsJob},
		{Name: KindAll, Timeout: 30 * time.Minute, MaxAttempts: 5, Backoff: time.Minute, Handle: d.allJob},
		{Name: KindWaivers, Timeout: time.Minute, MaxAttempts: 3, Backoff: 10 * time.Second, Every: WaiverSweep, Handle: d.waiversJob},
	}
}

// Versions has versions decided again, in the caller's transaction.
func (d *Decider) Versions(ctx context.Context, tx pgx.Tx, ids []int64, cause string) error {
	if len(ids) == 0 {
		return nil
	}
	return d.opts.Queue.Enqueue(ctx, tx, jobs.Spec{Kind: KindVersions, Payload: Payload{VersionIDs: ids, Cause: cause}}) //nolint:wrapcheck // Says what failed.
}

// All has every version decided again, in the caller's transaction.
func (d *Decider) All(ctx context.Context, db jobs.DB, cause string) error {
	return d.opts.Queue.Enqueue(ctx, db, jobs.Spec{Kind: KindAll, Key: "all", Payload: Payload{Cause: cause}}) //nolint:wrapcheck // Says what failed.
}

func (d *Decider) versionsJob(ctx context.Context, j jobs.Job) error {
	var p Payload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return fmt.Errorf("%s payload: %w", KindVersions, err)
	}
	rs, err := d.rules(ctx)
	if err != nil {
		return err
	}
	for start := 0; start < len(p.VersionIDs); start += page {
		vs, err := d.opts.Catalog.Versions(ctx, p.VersionIDs[start:min(start+page, len(p.VersionIDs))])
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		if err := d.decide(ctx, rs, vs, p.Cause); err != nil {
			return err
		}
	}
	return nil
}

func (d *Decider) allJob(ctx context.Context, j jobs.Job) error {
	var p Payload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return fmt.Errorf("%s payload: %w", KindAll, err)
	}
	rs, err := d.rules(ctx)
	if err != nil {
		return err
	}
	var after int64
	for {
		vs, err := d.opts.Catalog.VersionsAfter(ctx, after, page)
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		if len(vs) == 0 {
			return nil
		}
		if err := d.decide(ctx, rs, vs, p.Cause); err != nil {
			return err
		}
		after = vs[len(vs)-1].ID
	}
}

// SweepWaiversAt has waivers swept at a time, in the caller's
// transaction: when one's expiry warning is due, or it expires.
func (d *Decider) SweepWaiversAt(ctx context.Context, tx pgx.Tx, at time.Time) error {
	return d.opts.Queue.Enqueue(ctx, tx, jobs.Spec{Kind: KindWaivers, Key: "at " + at.UTC().Format(time.RFC3339Nano), At: at}) //nolint:wrapcheck // Says what failed.
}

func (d *Decider) waiversJob(ctx context.Context, _ jobs.Job) error {
	n, err := d.opts.Store.SweepWaivers(ctx)
	if n > 0 {
		d.opts.Log.InfoContext(ctx, "policy: waivers expiring or expired", "count", n)
	}
	return err //nolint:wrapcheck // Says what failed.
}

// rules compiles the rules of every policy in force. They compiled when
// applied, so an error here is a bug or a database problem.
func (d *Decider) rules(ctx context.Context) ([]*rules.Compiled, error) {
	ps, err := d.opts.Store.Policies(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // Says what failed.
	}
	var out []*rules.Compiled
	for _, p := range ps {
		for _, r := range p.Rules {
			c, err := rules.Compile(r)
			if err != nil {
				return nil, fmt.Errorf("policy %s revision %d: %w", p.Name, p.Revision, err)
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// decide evaluates rs for vs and records the verdicts.
func (d *Decider) decide(ctx context.Context, rs []*rules.Compiled, vs []catalog.Version, cause string) error {
	facts, err := d.facts(ctx, vs)
	if err != nil {
		return err
	}
	purls := make(map[int64]string, len(vs))
	for i, v := range vs {
		purls[v.ID] = facts[i].Version.PURL
	}
	exempt, err := d.opts.Store.Exemptions(ctx, purls)
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	verdicts := make([]policy.Verdict, 0, len(vs))
	aging := map[int64]time.Time{}
	for i, v := range vs {
		out := rules.DecideWith(rs, rules.StageContinuous, facts[i], exempt[v.ID])
		verdict := policy.Verdict{VersionID: v.ID, PURL: facts[i].Version.PURL, Outcome: out, Groups: groups(rs, out)}
		var next time.Time
		verdict.Rescans, next = rescans(rs, facts[i])
		if !next.IsZero() {
			aging[v.ID] = next
		}
		verdicts = append(verdicts, verdict)
	}
	if err := d.withPaths(ctx, verdicts); err != nil {
		return err
	}
	n, err := d.opts.Store.Record(ctx, verdicts, cause)
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	if err := d.decideWhenAged(ctx, aging); err != nil {
		return err
	}
	if n > 0 {
		d.opts.Log.InfoContext(ctx, "policy: decisions changed", "count", n, "cause", cause)
	}
	return nil
}

// facts returns the facts of each version, in order.
func (d *Decider) facts(ctx context.Context, vs []catalog.Version) ([]rules.Facts, error) {
	ids := make([]int64, len(vs))
	for i, v := range vs {
		ids[i] = v.ID
	}
	advisories := map[int64][]rules.Advisory{}
	if d.opts.Advisories != nil {
		var err error
		if advisories, err = d.opts.Advisories.OpenAdvisories(ctx, ids); err != nil {
			return nil, err //nolint:wrapcheck // Says what failed.
		}
	}
	now := d.opts.Clock.Now().UTC()
	out := make([]rules.Facts, len(vs))
	purls := make([]string, len(vs))
	for i, v := range vs {
		pkg, ver := rules.FactsOf(v.Package, v.Version)
		ver.Published = v.PublishedAt
		out[i] = rules.Facts{Package: pkg, Version: ver, Advisories: advisories[v.ID], Now: now}
		purls[i] = ver.PURL
	}
	scans, err := d.opts.Store.LatestScans(ctx, purls)
	if err != nil {
		return nil, err //nolint:wrapcheck // Says what failed.
	}
	for i := range out {
		out[i].Scans = scans[purls[i]]
	}
	return out, nil
}

// rescans are the scans a version's scan rules ask for, and when a pass
// it has next outlives one.
func rescans(rs []*rules.Compiled, f rules.Facts) ([]policy.Rescan, time.Time) {
	want, next := rules.Rescans(rs, rules.StageContinuous, f)
	var out []policy.Rescan
	for _, w := range want {
		out = append(out, policy.Rescan{Scanner: w.Scanner, Rule: w.Rule})
	}
	return out, next
}

// withPaths names the artifact each rescan is of, and where edges serve
// it.
func (d *Decider) withPaths(ctx context.Context, verdicts []policy.Verdict) error {
	var ids []int64
	for _, v := range verdicts {
		if len(v.Rescans) > 0 {
			ids = append(ids, v.VersionID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	paths, err := d.opts.Catalog.ArtifactPaths(ctx, ids)
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	for i, v := range verdicts {
		a := paths[v.VersionID]
		for j := range v.Rescans {
			verdicts[i].Rescans[j].Filename, verdicts[i].Rescans[j].Path = a.Filename, a.Path
		}
	}
	return nil
}

// decideWhenAged has versions decided again when a pass they have
// outlives a scan rule's valid_for, so they are scanned again. The key
// makes one job per version and time, however often it is decided first.
func (d *Decider) decideWhenAged(ctx context.Context, aging map[int64]time.Time) error {
	for id, at := range aging {
		err := d.opts.Queue.Enqueue(ctx, d.opts.DB, jobs.Spec{
			Kind: KindVersions, Key: fmt.Sprintf("aged %d %s", id, at.UTC().Format(time.RFC3339Nano)), At: at,
			Payload: Payload{VersionIDs: []int64{id}, Cause: CauseScanAged},
		})
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
	}
	return nil
}

// groups is who the enforce approval rules that keep out a version want to
// approve, sorted.
func groups(rs []*rules.Compiled, out rules.Outcome) []string {
	var gs []string
	for _, m := range out.Matches {
		if m.Effect != rules.EffectRequire || m.Mode != rules.ModeEnforce || m.Satisfied != "" {
			continue
		}
		for _, r := range rs {
			if r.ID == m.Rule && r.Approval != nil && r.Approval.Group != "" {
				gs = append(gs, r.Approval.Group)
			}
		}
	}
	slices.Sort(gs)
	return slices.Compact(gs)
}
