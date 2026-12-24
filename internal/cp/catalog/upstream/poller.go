package upstream

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/catalog"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// KindReleases is the job that reads releases (DESIGN §7.5).
const KindReleases = "catalog.releases"

// perRun caps the packages one run reads; the rest wait for the next.
const perRun = 1000

// Options configure a Poller.
type Options struct {
	Catalog catalog.Service
	Source  catalog.Upstream
	Clock   clock.Clock
	Log     *slog.Logger
	// Every is how often each package's releases are read
	// (upstream.poll_every).
	Every time.Duration
	// Window: packages edges served within it are read, and releases
	// published within it are added to the catalog (upstream.window).
	Window time.Duration
}

// Poller records publish times and new releases of the packages in use.
type Poller struct{ opts Options }

// NewPoller returns a Poller.
func NewPoller(opts Options) *Poller { return &Poller{opts: opts} }

// Kinds are the Poller's jobs, for the job runner.
func (p *Poller) Kinds() []jobs.Kind {
	return []jobs.Kind{{
		Name: KindReleases, Timeout: 30 * time.Minute, MaxAttempts: 3, Backoff: time.Minute, Every: p.opts.Every, Handle: p.poll,
	}}
}

func (p *Poller) poll(ctx context.Context, _ jobs.Job) error {
	_, err := p.Poll(ctx)
	return err
}

// Poll reads the releases of each package in use that is due, and
// returns how many it read. A package whose registry cannot be read is
// tried again next run; Poll fails only if every package it tried did.
func (p *Poller) Poll(ctx context.Context) (int, error) {
	now := p.opts.Clock.Now().UTC()
	// Due a little early, so that a run every Every reads each package.
	pkgs, err := p.opts.Catalog.PackagesToPoll(ctx, now.Add(-p.opts.Window), now.Add(-p.opts.Every*9/10), perRun)
	if err != nil {
		return 0, err //nolint:wrapcheck // Says what failed.
	}
	var (
		read, added int
		errs        []error
	)
	for _, pkg := range pkgs {
		rs, err := p.opts.Source.Releases(ctx, pkg)
		if errors.Is(err, ErrUnsupported) || errors.Is(err, ErrNotFound) {
			rs, err = nil, nil // Marked read with no releases, so that it is not asked about every run.
		}
		if err != nil {
			if ctx.Err() != nil {
				return read, ctx.Err() //nolint:wrapcheck // The run was stopped.
			}
			p.opts.Log.WarnContext(ctx, "catalog: could not read releases", "package", pkg, obs.KeyErr, err)
			errs = append(errs, err)
			continue
		}
		r, err := p.opts.Catalog.RecordReleases(ctx, pkg, rs, now.Add(-p.opts.Window), p.opts.Clock.Now().UTC())
		if err != nil {
			return read, err //nolint:wrapcheck // Says what failed.
		}
		read++
		added += len(r.Added)
	}
	if added > 0 {
		p.opts.Log.InfoContext(ctx, "catalog: new releases", "packages", read, "added", added)
	}
	if len(pkgs) > 0 && read == 0 && len(errs) > 0 {
		return 0, fmt.Errorf("read no package's releases (%d failed): %w", len(errs), errs[0])
	}
	return read, nil
}
