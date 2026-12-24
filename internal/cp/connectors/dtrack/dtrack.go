// Package dtrack connects Dependency-Track (DESIGN §7.6, ADR-0018): when a
// build says it finished, its SBOM goes to the Dependency-Track project of
// the same name, as the version named by its branch; and Dependency-Track's
// findings and analyses come back, on a schedule, as findings and VEX
// statements of source dtrack.
package dtrack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/connectors"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/sbom"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

// Job kinds.
const (
	KindUpload = "dtrack.upload"
	KindPull   = "dtrack.pull"
)

// Source is the findings source Dependency-Track's findings are stored as.
const Source = "dtrack"

// Actor is who the audit log says ingested them.
const Actor = "connector:dtrack"

// DefaultBranch is the project version of a build that names no branch.
const DefaultBranch = "main"

// Options are a Connector's dependencies.
type Options struct {
	URL, APIKey string
	HTTP        *http.Client // nil: a client with a 2 minute timeout
	DB          jobs.DB      // where jobs are queued
	Queue       jobs.Enqueuer
	Identity    identity.Service
	SBOM        sbom.Service
	Ingest      vuln.Ingester
	PullEvery   time.Duration
	UploadDelay time.Duration
	Clock       clock.Clock
	Log         *slog.Logger
}

var _ connectors.DTrack = (*Connector)(nil)

// Connector uploads build SBOMs and pulls findings.
type Connector struct {
	opts Options
	c    *client
}

// New returns a Connector.
func New(o Options) *Connector {
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 2 * time.Minute}
	}
	return &Connector{opts: o, c: &client{base: strings.TrimRight(o.URL, "/"), key: o.APIKey, hc: o.HTTP}}
}

type uploadPayload struct {
	Build string `json:"build"` // project~build
}

// BuildFinished implements connectors.DTrack: it queues the upload of a
// build's SBOM, UploadDelay from now. A build that says so again is
// uploaded again.
func (c *Connector) BuildFinished(ctx context.Context, build shared.Identity) error {
	return c.opts.Queue.Enqueue(ctx, c.opts.DB, jobs.Spec{ //nolint:wrapcheck // Says what failed.
		Kind: KindUpload, Key: build.String(), Payload: uploadPayload{Build: build.String()},
		At: c.opts.Clock.Now().Add(c.opts.UploadDelay),
	})
}

// Sync implements connectors.DTrack: it queues a pull now.
func (c *Connector) Sync(ctx context.Context) error {
	return c.opts.Queue.Enqueue(ctx, c.opts.DB, jobs.Spec{Kind: KindPull, Key: "sync"}) //nolint:wrapcheck // Says what failed.
}

// Kinds are the connector's job kinds.
func (c *Connector) Kinds() []jobs.Kind {
	return []jobs.Kind{
		{Name: KindUpload, Timeout: 5 * time.Minute, MaxAttempts: 10, Backoff: 30 * time.Second, Handle: c.handleUpload},
		{Name: KindPull, Timeout: 30 * time.Minute, MaxAttempts: 3, Backoff: time.Minute, Every: c.opts.PullEvery, Handle: c.handlePull},
	}
}

func (c *Connector) handleUpload(ctx context.Context, j jobs.Job) error {
	var p uploadPayload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return fmt.Errorf("dtrack.upload payload: %w", err)
	}
	who, err := shared.Parse(p.Build)
	if err != nil {
		return fmt.Errorf("dtrack.upload build %q: %w", p.Build, err)
	}
	b, err := c.opts.Identity.BuildByName(ctx, who)
	if err != nil {
		return fmt.Errorf("dtrack.upload: build %s: %w", who, err)
	}
	doc, err := c.opts.SBOM.Build(ctx, sbom.Subject{ID: "bld_" + b.ID, Name: b.Project, Version: b.Name, LedgerID: b.ID}, sbom.FormatCycloneDX)
	if err != nil {
		return fmt.Errorf("dtrack.upload: SBOM of %s: %w", who, err)
	}
	version := b.Metadata.Branch
	if version == "" {
		version = DefaultBranch
	}
	if err := c.c.upload(ctx, b.Project, version, doc.Body); err != nil {
		return err
	}
	c.opts.Log.InfoContext(ctx, "dtrack: uploaded build SBOM", "build", who.String(), "project_version", version, "components", doc.Components)
	return nil
}

func (c *Connector) handlePull(ctx context.Context, _ jobs.Job) error {
	all, err := c.c.projects(ctx)
	if err != nil {
		return err
	}
	var ps []pulled
	for _, p := range all {
		if p.Active != nil && !*p.Active {
			continue
		}
		ok, err := c.isProject(ctx, p.Name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		got := pulled{Project: p}
		if got.Components, err = c.c.components(ctx, p); err != nil {
			return err
		}
		if got.Findings, err = c.c.findings(ctx, p); err != nil {
			return err
		}
		ps = append(ps, got)
	}
	if len(ps) == 0 {
		c.opts.Log.InfoContext(ctx, "dtrack: no Dependency-Track project is an Airlock project", "projects", len(all))
		return nil
	}
	raw, err := vdr(ps)
	if err != nil {
		return err
	}
	res, err := c.opts.Ingest.Ingest(ctx, Actor, Source, "cyclonedx", raw)
	if err != nil {
		return fmt.Errorf("dtrack.pull: ingest: %w", err)
	}
	c.opts.Log.InfoContext(ctx, "dtrack: pulled findings", "project_versions", len(ps), "versions", res.Versions, "opened", res.Opened, "resolved", res.Resolved)
	return nil
}

// isProject reports whether a Dependency-Track project's name is an
// Airlock project's path: only those are read back.
func (c *Connector) isProject(ctx context.Context, name string) (bool, error) {
	_, err := c.opts.Identity.ProjectByPath(ctx, name)
	switch {
	case errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrInvalid):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("dtrack.pull: project %q: %w", name, err)
	}
	return true, nil
}
