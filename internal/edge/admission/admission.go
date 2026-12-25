// Package admission answers the engine's scanner contract for every cache
// miss (DESIGN §7.4 "Enforcement at the edge"): a version with a denied
// decision is refused; otherwise the policy's admission-stage rules run
// against the snapshot's facts, with the advisory index's advisories for
// the version, and the snapshot's exemptions of it (approvals and
// waivers). An enforce deny refuses, as does an enforce approval rule,
// whose refusal says approval has been requested. Otherwise, if the control plane
// has not answered a snapshot poll within StaleAfter, a closed fail mode
// refuses and an open one admits with a warning (ARCH-FAIL-2). With no
// policy in the snapshot, everything is admitted.
//
// Admission reads only the edge's memory; it never calls the control
// plane (ARCH-PLANE-1).
package admission

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/git-pkgs/purl"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/michaelwinser/airlock/internal/edge/snapsync"
	"github.com/michaelwinser/airlock/internal/shared/clock"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Path is where the engine sends scan requests.
const Path = "/_airlock/admission"

// State is what admission decides from.
type State interface {
	State() (snapsync.State, bool)
	Fresh(maxAge time.Duration) bool
}

// Notice is a verdict on a version the snapshot has no decision on, for
// the control plane to record (admission.notice): the engine fetched the
// version from upstream, so it exists.
type Notice struct {
	Ecosystem string
	Package   string // versionless package URL
	Version   string
	Filename  string
	Size      int64
	Allowed   bool
}

// Options configures the handler. All fields are required but Notify.
type Options struct {
	State      State
	Token      string        // the bearer token the engine sends
	StaleAfter time.Duration // snapshot.stale_after
	Clock      clock.Clock
	Log        *slog.Logger
	Metrics    prometheus.Registerer
	// Notify gets every verdict on a version without a decision; it must
	// not block. Nil sends none.
	Notify func(Notice)
	// Scanners are called once admission's own decision admits a version
	// (DESIGN §7.6); any refusing or failing refuses it. HTTP calls them;
	// nil means a client of its own.
	Scanners []Scanner
	HTTP     *http.Client
	// Verdicts gets every scan's verdicts; it must not block. Nil sends
	// none.
	Verdicts func([]ScanVerdict)
}

// Request is the engine's scan request; only what admission uses.
type Request struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
	Filename  string `json:"filename"`
	Size      int64  `json:"size"`
}

// Verdict is the scanner contract's answer.
type Verdict struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// Why a verdict was given, as the metric counts them.
const (
	whyNoPolicy  = "no_policy"
	whyDecision  = "decision"
	whyRule      = "rule"
	whyPending   = "pending"
	whyStale     = "stale"
	whyStaleOpen = "stale_open"
	whyAllowed   = "allowed"
	whyInvalid   = "invalid"
	whyScan      = "scan"
)

type handler struct {
	opts    Options
	verdict *prometheus.CounterVec
}

// New returns the admission handler.
func New(opts Options) (http.Handler, error) {
	if opts.State == nil || opts.Token == "" || opts.StaleAfter <= 0 || opts.Clock == nil || opts.Log == nil || opts.Metrics == nil {
		return nil, errors.New("admission: every option is required")
	}
	h := &handler{opts: opts, verdict: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "airlock_edge_admissions_total",
		Help: "Admission verdicts for cache misses, by result (allowed, denied) and why: no_policy, decision, rule, pending, stale, stale_open, allowed, invalid or scan (a scanner refused or failed).",
	}, []string{"result", "why"})}
	if err := opts.Metrics.Register(h.verdict); err != nil {
		return nil, fmt.Errorf("register admission metrics: %w", err)
	}
	if h.opts.HTTP == nil {
		h.opts.HTTP = &http.Client{} // Each scan has its own deadline (Scanner.Timeout).
	}
	mux := http.NewServeMux()
	mux.Handle("POST "+Path, h)
	return mux, nil
}

const maxRequest = 64 << 10

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(auth), []byte(h.opts.Token)) != 1 {
		http.Error(w, "airlock admission: unauthorized", http.StatusUnauthorized)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequest))
	var req Request
	if err != nil || json.Unmarshal(raw, &req) != nil {
		http.Error(w, "airlock admission: bad request", http.StatusBadRequest)
		return
	}
	v, why := h.Decide(req)
	if v.Allowed && len(h.opts.Scanners) > 0 {
		v, why = h.scanned(r.Context(), raw, req, v, why)
	}
	result := "allowed"
	if !v.Allowed {
		result = "denied"
	}
	h.verdict.WithLabelValues(result, why).Inc()
	h.notify(req, v, why)
	if !v.Allowed || why == whyStaleOpen {
		h.opts.Log.InfoContext(r.Context(), "admission", "purl", req.PURL, "allowed", v.Allowed, "why", why, "reason", v.Reason)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // The engine treats a broken answer as a refusal.
}

// scanned has the scanners scan an artifact admission admits, and
// returns the verdict with theirs.
func (h *handler) scanned(ctx context.Context, raw []byte, req Request, v Verdict, why string) (Verdict, string) {
	pkg, version, err := parse(req)
	if err != nil {
		return Verdict{Reason: "airlock: the engine sent a package URL admission cannot read (" + err.Error() + "); report this to your Airlock operator"}, whyInvalid
	}
	vs := h.scan(ctx, raw, req, pkg, version)
	if len(vs) > 0 && h.opts.Verdicts != nil {
		h.opts.Verdicts(vs)
	}
	if reason, refused := scanRefusal(vs, pkg, version); refused {
		return Verdict{Reason: reason}, whyScan
	}
	return v, why
}

// notify sends a notice for a verdict on a version without a decision.
func (h *handler) notify(req Request, v Verdict, why string) {
	if h.opts.Notify == nil || why == whyDecision || why == whyNoPolicy || why == whyInvalid {
		return
	}
	pkg, version, err := parse(req)
	if err != nil {
		return
	}
	eco, _, _ := strings.Cut(strings.TrimPrefix(pkg, "pkg:"), "/")
	h.opts.Notify(Notice{Ecosystem: eco, Package: pkg, Version: version, Filename: req.Filename, Size: max(req.Size, 0), Allowed: v.Allowed})
}

// Decide returns the verdict for req, and why.
func (h *handler) Decide(req Request) (Verdict, string) {
	st, ok := h.opts.State.State()
	if !ok || st.Snapshot.Policy == nil {
		return Verdict{Allowed: true}, whyNoPolicy
	}
	pkg, version, err := parse(req)
	if err != nil {
		return Verdict{Reason: "airlock: the engine sent a package URL admission cannot read (" + err.Error() + "); report this to your Airlock operator"}, whyInvalid
	}
	if d, ok := st.Snapshot.Decisions.Denial(pkg + "@" + version); ok {
		return Verdict{Reason: d.Reason}, whyDecision
	}
	p, ver := rules.FactsOf(pkg, version)
	facts := rules.Facts{Package: p, Version: ver, Advisories: st.Index.Advisories(pkg, version), Now: h.opts.Clock.Now()}
	switch out := rules.DecideWith(st.Rules, rules.StageAdmission, facts, st.Snapshot.Exempt(pkg, version)); out.State {
	case rules.Denied:
		return Verdict{Reason: out.Explain(pkg + "@" + version)}, whyRule
	case rules.Pending:
		return Verdict{Reason: out.Explain(pkg + "@" + version)}, whyPending
	}
	if !h.opts.State.Fresh(h.opts.StaleAfter) {
		if st.Snapshot.Policy.FailMode != "open" {
			return Verdict{Reason: fmt.Sprintf("airlock: the control plane has not answered for over %s, and the policy fails closed, "+
				"so versions not already cached are refused until it is back; try again in a few minutes, or ask your Airlock operator", h.opts.StaleAfter)}, whyStale
		}
		h.opts.Log.Warn("admitting a version while the control plane is unreachable: the policy fails open", "purl", pkg+"@"+version)
		return Verdict{Allowed: true}, whyStaleOpen
	}
	return Verdict{Allowed: true}, whyAllowed
}

// parse returns the versionless package URL as the catalog and the
// advisory index spell it, and the version.
func parse(req Request) (string, string, error) {
	p, err := purl.Parse(req.PURL)
	if err != nil {
		return "", "", fmt.Errorf("parse %q: %w", req.PURL, err)
	}
	version := p.Version
	if version == "" {
		return "", "", fmt.Errorf("%q has no version", req.PURL)
	}
	p.Version, p.Qualifiers, p.Subpath = "", nil, ""
	return p.ComparisonForm().String(), version, nil
}
