// Package match turns advisories and catalog versions into findings
// (DESIGN §6.8 step 2). Three job kinds keep findings current:
//
//   - vuln.match_advisory, keyed by advisory ID, enqueued when sync stores
//     a new or changed advisory: every catalog version of the packages it
//     names is checked against it, and its findings follow (a withdrawal
//     resolves them all);
//   - vuln.match_versions, enqueued when the catalog first sees versions:
//     each is checked against the advisories for its package;
//   - vuln.match_all, enqueued after an ecosystem bootstraps: every
//     catalog version, a page at a time.
//
// Each runs in a matching transaction that holds per-package locks
// (vuln/store), so concurrent jobs for one package take turns, and each is
// idempotent: running one again changes nothing.
package match

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/cp/vuln/external"
	"github.com/michaelwinser/airlock/internal/cp/vuln/store"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

// Job kinds.
const (
	KindAdvisory = "vuln.match_advisory"
	KindVersions = "vuln.match_versions"
	KindAll      = "vuln.match_all"
)

// page is how many catalog versions vuln.match_all matches per transaction.
const page = 500

// Catalog is what matching reads from the catalog module.
type Catalog interface {
	// Record puts versions a report names in the catalog.
	Record(ctx context.Context, seen []catalog.Seen) (map[catalog.VersionKey]int64, error)
	Versions(ctx context.Context, ids []int64) ([]catalog.Version, error)
	VersionsOf(ctx context.Context, pkg, version string) ([]catalog.Version, error)
	VersionsAfter(ctx context.Context, after int64, limit int) ([]catalog.Version, error)
}

// Changed is called in the matching transaction with the finding groups
// matching opened or resolved (store.Matching.Regroup), so that
// notifications commit with the findings.
type Changed func(ctx context.Context, m *store.Matching, changes []vuln.FindingChange) error

// Options are a Matcher's dependencies.
type Options struct {
	Store   *store.Store
	Catalog Catalog
	IDs     id.Generator
	Clock   clock.Clock // dates reports (Ingest)
	Log     *slog.Logger
	Changed Changed // may be nil
	// Considered, if set, is called in the matching transaction with every
	// version matching considered: their open advisories may have changed,
	// so policy decides them again.
	Considered func(ctx context.Context, tx pgx.Tx, versionIDs []int64) error
}

// Matcher runs the matching jobs.
type Matcher struct{ opts Options }

// New returns a Matcher.
func New(opts Options) *Matcher { return &Matcher{opts: opts} }

// VersionsPayload is vuln.match_versions' payload.
type VersionsPayload struct {
	VersionIDs []int64 `json:"version_ids"`
}

// Kinds are the matching job kinds.
func (m *Matcher) Kinds() []jobs.Kind {
	return []jobs.Kind{
		{Name: KindAdvisory, Timeout: 5 * time.Minute, MaxAttempts: 5, Backoff: 30 * time.Second, Handle: m.advisoryJob},
		{Name: KindVersions, Timeout: 5 * time.Minute, MaxAttempts: 5, Backoff: 30 * time.Second, Handle: m.versionsJob},
		{Name: KindAll, Timeout: 30 * time.Minute, MaxAttempts: 3, Backoff: time.Minute, Handle: m.allJob},
	}
}

func (m *Matcher) advisoryJob(ctx context.Context, j jobs.Job) error {
	if j.Key == "" {
		return fmt.Errorf("%s: no advisory ID", KindAdvisory)
	}
	return m.Advisory(ctx, j.Key)
}

func (m *Matcher) versionsJob(ctx context.Context, j jobs.Job) error {
	var p VersionsPayload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return fmt.Errorf("%s payload: %w", KindVersions, err)
	}
	vs, err := m.opts.Catalog.Versions(ctx, p.VersionIDs)
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	return m.Versions(ctx, vs)
}

func (m *Matcher) allJob(ctx context.Context, _ jobs.Job) error {
	var after int64
	for {
		vs, err := m.opts.Catalog.VersionsAfter(ctx, after, page)
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		if len(vs) == 0 {
			return nil
		}
		if err := m.Versions(ctx, vs); err != nil {
			return err
		}
		after = vs[len(vs)-1].ID
	}
}

// Advisory reconciles one advisory's findings with the catalog.
func (m *Matcher) Advisory(ctx context.Context, advisoryID string) error {
	var pkgs []string
	err := m.opts.Store.Match(ctx, m.opts.IDs, nil, func(ctx context.Context, tx *store.Matching) error {
		a, ok, err := tx.Advisory(ctx, advisoryID)
		if ok {
			pkgs = a.Packages
		}
		return err //nolint:wrapcheck // Says what failed.
	})
	if err != nil {
		return err //nolint:wrapcheck // Says what failed.
	}
	return m.opts.Store.Match(ctx, m.opts.IDs, pkgs, func(ctx context.Context, tx *store.Matching) error { //nolint:wrapcheck // Says what failed.
		a, ok, err := tx.Advisory(ctx, advisoryID)
		if err != nil || !ok {
			return err //nolint:wrapcheck // Says what failed.
		}
		var want []vuln.Finding
		var versions []int64
		for _, pkg := range a.Packages {
			vs, err := m.opts.Catalog.VersionsOf(ctx, pkg, "")
			if err != nil {
				return err //nolint:wrapcheck // Says what failed.
			}
			for _, v := range vs {
				versions = append(versions, v.ID)
				if a.Affects(v.Package, v.Version) {
					want = append(want, finding(a.ID, v))
				}
			}
		}
		reason := func(string) string { return resolveReason(a) }
		changes, err := tx.Reconcile(ctx, store.Scope{AdvisoryID: a.ID}, want, reason)
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		return m.changed(ctx, tx, versions, changes)
	})
}

// Versions reconciles some versions' findings with the advisories.
func (m *Matcher) Versions(ctx context.Context, vs []catalog.Version) error {
	if len(vs) == 0 {
		return nil
	}
	var pkgs []string
	ids := make([]int64, len(vs))
	for i, v := range vs {
		ids[i] = v.ID
		if !slices.Contains(pkgs, v.Package) {
			pkgs = append(pkgs, v.Package)
		}
	}
	return m.opts.Store.Match(ctx, m.opts.IDs, pkgs, func(ctx context.Context, tx *store.Matching) error { //nolint:wrapcheck // Says what failed.
		advisories, err := tx.Advisories(ctx, pkgs)
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		byID := map[string]vuln.Advisory{}
		var want []vuln.Finding
		for _, a := range advisories {
			byID[a.ID] = a
			for _, v := range vs {
				if a.Affects(v.Package, v.Version) {
					want = append(want, finding(a.ID, v))
				}
			}
		}
		reason := func(advisoryID string) string { return resolveReason(byID[advisoryID]) }
		changes, err := tx.Reconcile(ctx, store.Scope{VersionIDs: ids}, want, reason)
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		return m.changed(ctx, tx, ids, changes)
	})
}

// changed regroups the findings of versions, the versions matching
// considered, and of those it changed, and tells Changed which groups
// opened or resolved.
func (m *Matcher) changed(ctx context.Context, tx *store.Matching, versions []int64, changes []vuln.FindingChange) error {
	for _, c := range changes {
		m.opts.Log.InfoContext(ctx, "vuln: finding "+c.Change, "advisory", c.AdvisoryID, "package", c.Package, "version", c.Version, "reason", c.Reason)
		if !slices.Contains(versions, c.VersionID) {
			versions = append(versions, c.VersionID)
		}
	}
	if m.opts.Considered != nil && len(versions) > 0 {
		if err := m.opts.Considered(ctx, tx.Tx(), versions); err != nil {
			return err
		}
	}
	groups, err := tx.Regroup(ctx, versions, changes)
	if err != nil || m.opts.Changed == nil || len(groups) == 0 {
		return err //nolint:wrapcheck // Says what failed.
	}
	return m.opts.Changed(ctx, tx, groups)
}

func finding(advisoryID string, v catalog.Version) vuln.Finding {
	return vuln.Finding{AdvisoryID: advisoryID, VersionID: v.ID, Package: v.Package, Version: v.Version}
}

// resolveReason says why an advisory no longer affects a version it did.
func resolveReason(a vuln.Advisory) string {
	if !a.Withdrawn.IsZero() {
		return vuln.ReasonWithdrawn
	}
	return vuln.ReasonNotAffected
}

// scope is the packages and catalog IDs of the versions a report names.
func scope(r external.Report, ids map[external.Version]int64) ([]string, []int64, error) {
	var pkgs []string
	vids := make([]int64, 0, len(r.Versions))
	for _, v := range r.Versions {
		id, ok := ids[v]
		if !ok {
			return nil, nil, fmt.Errorf("version %s@%s is not in the catalog", v.Package, v.Version)
		}
		vids = append(vids, id)
		if !slices.Contains(pkgs, v.Package) {
			pkgs = append(pkgs, v.Package)
		}
	}
	slices.Sort(pkgs)
	return pkgs, vids, nil
}

// Report says where a report came from, for the audit log.
type Report struct {
	Actor, Source, Format string
}

// Reported stores a report from source (DESIGN §7.6): the findings of
// the versions it names become exactly the report's, as findings of
// source, which never touches another source's. ids are the catalog IDs
// of the report's versions; one missing is an error. As matching does, it
// regroups the versions' findings, has policy decide them again, and
// tells Changed which groups opened or resolved.
func (m *Matcher) Reported(ctx context.Context, from Report, r external.Report, ids map[external.Version]int64) (vuln.Ingested, error) {
	source := from.Source
	pkgs, vids, err := scope(r, ids)
	if err != nil {
		return vuln.Ingested{}, err
	}
	var advisories []vuln.Advisory
	want := make([]vuln.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if !slices.ContainsFunc(advisories, func(a vuln.Advisory) bool { return a.ID == f.Advisory.ID }) {
			advisories = append(advisories, f.Advisory)
		}
		want = append(want, vuln.Finding{AdvisoryID: f.Advisory.ID, VersionID: ids[f.Version], Package: f.Package, Version: f.Version.Version})
	}
	out := vuln.Ingested{Versions: len(vids)}
	err = m.opts.Store.Match(ctx, m.opts.IDs, pkgs, func(ctx context.Context, tx *store.Matching) error {
		if err := tx.StoreReported(ctx, source, advisories); err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		reason := func(string) string { return vuln.ReasonNotAffected }
		changes, err := tx.Reconcile(ctx, store.Scope{Source: source, VersionIDs: vids}, want, reason)
		if err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		for _, c := range changes {
			if c.Change == vuln.ChangeResolved {
				out.Resolved++
			} else {
				out.Opened++
			}
		}
		if err := audit.Write(ctx, tx.Tx(), audit.Entry{
			ID: m.opts.IDs.New(), At: m.opts.Clock.Now().UTC(), Actor: from.Actor, Action: "findings.ingest", Target: "source:" + source,
			After: map[string]any{"format": from.Format, "versions": out.Versions, "findings": len(want), "opened": out.Opened, "resolved": out.Resolved},
		}); err != nil {
			return err //nolint:wrapcheck // Says what failed.
		}
		return m.changed(ctx, tx, vids, changes)
	})
	if err != nil {
		return vuln.Ingested{}, err //nolint:wrapcheck // Says what failed.
	}
	return out, nil
}

var _ vuln.Ingester = (*Matcher)(nil)

// Ingest implements vuln.Ingester: it parses the report, puts the
// versions it names in the catalog, and stores it (Reported).
func (m *Matcher) Ingest(ctx context.Context, actor, source, format string, raw []byte) (vuln.Ingested, error) {
	if err := vuln.CheckSource(source); err != nil {
		return vuln.Ingested{}, err //nolint:wrapcheck // Says what is wrong.
	}
	now := m.opts.Clock.Now().UTC()
	r, err := external.Parse(format, raw, now)
	if err != nil {
		return vuln.Ingested{}, err //nolint:wrapcheck // Says what is wrong.
	}
	seen := make([]catalog.Seen, len(r.Versions))
	for i, v := range r.Versions {
		seen[i] = catalog.Seen{Ecosystem: ecosystemOf(v.Package), Package: v.Package, Version: v.Version, At: now}
	}
	keys, err := m.opts.Catalog.Record(ctx, seen)
	if err != nil {
		return vuln.Ingested{}, err //nolint:wrapcheck // Says what failed.
	}
	ids := make(map[external.Version]int64, len(keys))
	for k, id := range keys {
		ids[external.Version{Package: k.Package, Version: k.Version}] = id
	}
	return m.Reported(ctx, Report{Actor: actor, Source: source, Format: format}, r, ids)
}

// ecosystemOf is a package URL's type, which the catalog records as the
// ecosystem.
func ecosystemOf(pkg string) string {
	t, _, _ := strings.Cut(strings.TrimPrefix(pkg, "pkg:"), "/")
	return t
}
