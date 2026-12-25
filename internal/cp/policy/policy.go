// Package policy is the control plane's policy module (DESIGN §4.3, §7):
// policy documents, the decisions they produce, and the snapshot edges
// enforce them by, which it compiles and signs. Approvals, waivers and
// asynchronous requirements arrive in M6.
//
// Published views (ARCH-MOD-4; migration 0033), a stable contract for
// the reports module, whose columns are only ever added:
//   - policy.pv_decisions: id, version_id, purl (versioned), state,
//     shadow_state, rules (the names of the rules that matched, sorted,
//     distinct), created_at, updated_at, state_since (when it last entered
//     its state).
package policy

import (
	"context"
	"errors"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// Signed is a snapshot as served: its revision and its signed envelope.
type Signed struct {
	Revision int64
	Schema   string // the envelope's snapshot schema
	Envelope []byte // snapshot.Envelope JSON, as signed
}

// Policy is one revision of a policy document.
type Policy struct {
	Name      string
	Revision  int64
	Source    string
	FailMode  string
	Rules     []rules.Rule
	AppliedBy string
	AppliedAt time.Time
}

// ErrNotFound means no policy of that name is in force, or no decision
// matches.
var ErrNotFound = errors.New("not found")

// DecisionPrefix starts every decision ID shown outside the control plane.
const DecisionPrefix = "d_"

// Decision is the policy module's verdict on one catalog version (DESIGN
// §7.3, ADR-0006).
type Decision struct {
	ID        string // DecisionPrefix and a ULID
	VersionID int64
	PURL      string // versioned package URL
	State     string // rules.Allowed, rules.Pending or rules.Denied
	Shadow    string // the state with monitor rules enforced too
	Matches   []rules.Match
	CreatedAt time.Time
	UpdatedAt time.Time
}

// DecisionEvent is one change to a decision.
type DecisionEvent struct {
	Seq        int64
	FromState  string // empty when the decision was created
	ToState    string
	FromShadow string
	ToShadow   string
	Matches    []rules.Match
	Cause      string
	At         time.Time
}

// Verdict is what the rules say about one version, to record as its
// decision.
type Verdict struct {
	VersionID int64
	PURL      string
	Outcome   rules.Outcome
	Groups    []string // who the approval rules that matched want to approve
	// Rescans are the scans the version's scan rules ask edges for; they
	// replace the version's earlier requests (DESIGN §7.6).
	Rescans []Rescan
}

// Service is the policy module's interface to the rest of the control
// plane.
type Service interface {
	// Snapshot returns the current snapshot, issuing a new revision first
	// if what it carries has changed since the last one. schema is the
	// form the edge asked for: snapshot.SchemaV2, or anything else for v1
	// (edges from before M4 ask for none).
	Snapshot(ctx context.Context, schema string) (Signed, error)
	// Part returns a snapshot part by digest, gzip-compressed JSON.
	Part(ctx context.Context, digest string) ([]byte, error)

	// Apply puts doc in force as its policy's next revision, audited as
	// actor. Applying the source already in force changes nothing and
	// reports changed false.
	Apply(ctx context.Context, actor string, doc Document) (p Policy, changed bool, err error)
	// Delete takes a policy out of force, audited as actor.
	Delete(ctx context.Context, actor, name string) error
	// Policy returns the revision of a policy in force.
	Policy(ctx context.Context, name string) (Policy, error)
	// Policies returns every policy in force, by name.
	Policies(ctx context.Context) ([]Policy, error)

	// Decision returns a decision by ID, with its history.
	Decision(ctx context.Context, id string) (Decision, []DecisionEvent, error)
	// DecisionFor returns the decision on a versioned package URL, in the
	// catalog's spelling, with its history.
	DecisionFor(ctx context.Context, purl string) (Decision, []DecisionEvent, error)
	// DecisionsByVersions returns the decisions on catalog versions, by
	// version ID; versions without one are absent.
	DecisionsByVersions(ctx context.Context, versionIDs []int64) (map[int64]Decision, error)
	// Why reconstructs what the policy does to a versioned package URL
	// (ARCH-POL-4).
	Why(ctx context.Context, purl string) (Why, error)

	// Approvals lists the requests in state (ApprovalOpen, ApprovalApproved
	// or ApprovalDenied), oldest first.
	Approvals(ctx context.Context, state string, after string, limit int) (reqs []ApprovalRequest, next string, err error)
	// Approval returns the request for a versioned package URL, in the
	// catalog's spelling, or by ID (ApprovalPrefix).
	Approval(ctx context.Context, purlOrID string) (ApprovalRequest, error)
	// RequestApproval opens a request for a catalog version, or records
	// who asked and why on the one already open, audited as actor. A
	// request already decided is returned as it is.
	RequestApproval(ctx context.Context, actor string, r Ask) (ApprovalRequest, error)
	// DecideApproval approves or denies a version, audited as actor with
	// the approver's name, and has it decided again. It answers
	// ErrNotFound if the version has no request: ask for it first.
	DecideApproval(ctx context.Context, actor string, d ApprovalDecision) (ApprovalRequest, error)

	// AddWaiver puts a waiver in force, audited as actor, and has the
	// versions it covers decided again.
	AddWaiver(ctx context.Context, actor string, w NewWaiver) (Waiver, error)
	// Waivers lists waivers, newest first: those in force, or all.
	Waivers(ctx context.Context, all bool) ([]Waiver, error)
	// Waiver returns a waiver by ID (WaiverPrefix).
	Waiver(ctx context.Context, id string) (Waiver, error)
	// RevokeWaiver takes a waiver out of force, audited as actor with the
	// name by, and has its versions decided again.
	RevokeWaiver(ctx context.Context, actor, id, by string) (Waiver, error)
}

// WaiverPrefix starts every waiver ID shown outside the control plane.
const WaiverPrefix = "w_"

// Waiver states.
const (
	WaiverActive  = "active"
	WaiverExpired = "expired"
	WaiverRevoked = "revoked"
)

// Waiver limits (DESIGN §7.5).
const (
	MaxWaiver     = 365 * 24 * time.Hour // the longest a waiver can last
	WaiverWarning = 7 * 24 * time.Hour   // how long before expiry waiver.expiring is sent
)

// Waiver is a justified, expiring exception to named rules for a
// version, or for every version of a package (DESIGN §7.5).
type Waiver struct {
	ID        string // WaiverPrefix and a ULID
	PURL      string // versioned, or versionless for every version
	Rules     []string
	Reason    string
	CreatedBy string // the signed-in person, or the name the admin token's caller gave
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedBy string
	RevokedAt time.Time
	State     string // WaiverActive, WaiverExpired or WaiverRevoked, as of the call
}

// NewWaiver is a waiver to add.
type NewWaiver struct {
	PURL      string // in the catalog's spelling, versioned or not
	Rules     []string
	Reason    string
	By        string
	ExpiresAt time.Time
}

// Waiver events, as webhooks name them.
const (
	EventWaiverAdded    = "waiver.added"
	EventWaiverRevoked  = "waiver.revoked"
	EventWaiverExpiring = "waiver.expiring"
	EventWaiverExpired  = "waiver.expired"
)

// WaiverChange is a waiver added, revoked, about to expire or expired.
type WaiverChange struct {
	Waiver Waiver
	Event  string // a waiver event type
}

// EventDecisionChanged is the webhook for a decision whose state changed.
const EventDecisionChanged = "decision.changed"

// DecisionChange is a version's effective state changing: a decision's
// state differing from before, or a first decision that is not allowed
// (a first allowed decision is the usual case, and not news).
type DecisionChange struct {
	PURL  string // versioned
	From  string // empty for a first decision
	To    string
	Cause string
	// Rules are the enforce rules that made the new state, in rule order.
	Rules []string
	At    time.Time
}

// ErrInvalidWaiver is a waiver without what it needs, naming a rule that
// is not in force, or expiring in the past or too far ahead.
var ErrInvalidWaiver = errors.New("invalid waiver")

// ApprovalPrefix starts every approval request ID shown outside the
// control plane.
const ApprovalPrefix = "apr_"

// Approval request states.
const (
	ApprovalOpen     = "open"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
)

// ApprovalRequest is a request to approve one catalog version (DESIGN
// §7.5): opened when its decision became pending, or when someone asked.
type ApprovalRequest struct {
	ID        string // ApprovalPrefix and a ULID
	VersionID int64
	PURL      string // versioned
	State     string
	Rules     []string // the approval rules that wanted it when it was opened
	Groups    []string // who those rules want to approve
	// RequestedBy and Reason are the name and reason of whoever asked for
	// the version; empty when its decision opened the request.
	RequestedBy, Reason string
	OpenedAt            time.Time
	// DecidedBy is the approver: a signed-in person, or the name the
	// admin token's caller gave (asserted, not verified).
	DecidedBy, DecidedReason string
	DecidedAt                time.Time
}

// Ask is someone asking for a version to be approved.
type Ask struct {
	VersionID int64
	PURL      string // versioned, in the catalog's spelling
	By        string // their name
	Reason    string
}

// ApprovalDecision is an approver's answer.
type ApprovalDecision struct {
	PURL    string // versioned, in the catalog's spelling
	Approve bool
	By      string // the approver's name
	Reason  string
	// MayDecide, if set, is asked with the request's groups whether the
	// approver may decide it (a signed-in person's roles, ADR-0020); nil
	// lets anyone (the admin token).
	MayDecide func(groups []string) bool
}

// ApprovalChange is a request opened or decided, for webhooks
// (approval.requested, approval.decided).
type ApprovalChange struct {
	Request ApprovalRequest
	Opened  bool // false: decided
}

// Errors from approvals.
var (
	// ErrInvalidApproval is a request or decision without a name or
	// reason it needs.
	ErrInvalidApproval = errors.New("invalid approval")
	// ErrNotApprover is a person deciding a request none of whose groups
	// they approve for.
	ErrNotApprover = errors.New("not an approver for this request")
)

// Why is what the policy does to one version, and why (airlockctl why).
type Why struct {
	PURL     string
	Decision *Decision // nil: the control plane has not seen the version
	History  []DecisionEvent
	// Revision is the first snapshot revision that carried the decision's
	// current state, from which edges enforce it; 0 if none has yet.
	Revision   int64
	RevisionAt time.Time
	// Cooldown lists the age rules that apply to the version's ecosystem.
	Cooldown []AgeRule
	// Exempt is what approvers and waivers in force say about the version:
	// an approval, or a waiver of an age rule, lifts its cooldown.
	Exempt rules.Exemption
	// Scans are scanners' verdicts on its artifact, newest first (M7).
	Scans []ScanVerdict
	// Rescans are the scans its scan rules ask edges for (M7).
	Rescans []Rescan
}

// DryRun is what applying a candidate policy would change: every catalog
// version whose state or shadow state would differ (DESIGN §7.4).
type DryRun struct {
	Policy    string // the candidate's name
	Versions  int    // catalog versions evaluated
	Changes   []Change
	Truncated bool // more changed than MaxDryRunChanges; Total counts them all
	Total     int
}

// MaxDryRunChanges caps the changes a dry run lists.
const MaxDryRunChanges = 1000

// Change is one version a candidate policy would decide differently.
type Change struct {
	VersionID     int64
	Package       string // versionless package URL
	Version       string
	PURL          string // versioned
	Before, After rules.Outcome
	// Projects used the version in the last 30 days (UsageWindow), most
	// recent first.
	Projects []string
}

// UsageWindow is how far back a dry run looks for projects that used a
// version.
const UsageWindow = 30 * 24 * time.Hour

// AgeRule is a require: {age} rule that applies to a version.
type AgeRule struct {
	Rule string
	Mode string
	Age  time.Duration
}
