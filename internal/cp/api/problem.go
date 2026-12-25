package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/reports"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/shared/obs"
)

// ProblemBase prefixes every problem type: each kind is a section of
// docs/api.md.
const ProblemBase = "https://github.com/michaelwinser/airlock/blob/main/docs/api.md#"

// kind is one error kind: a stable type, a title and a status.
type kind struct {
	slug   string
	title  string
	status int
}

// Error kinds. A kind's slug never changes meaning (ARCH-API-6).
var (
	kindUnauthorized = kind{"unauthorized", "Missing or invalid API token", http.StatusUnauthorized}
	kindNotFound     = kind{"not-found", "Not found", http.StatusNotFound}
	kindBadRequest   = kind{"bad-request", "Invalid request", http.StatusBadRequest}
	kindConflict     = kind{"conflict", "Already exists", http.StatusConflict}
	kindForbidden    = kind{"forbidden", "Forbidden", http.StatusForbidden}
	kindUnavailable  = kind{"unavailable", "Control plane temporarily unavailable", http.StatusServiceUnavailable}
	kindInternal     = kind{"internal", "Internal error", http.StatusInternalServerError}
)

// errUnauthorized is returned by authentication.
var errUnauthorized = errors.New("send Authorization: Bearer <token> with a valid API token")

// classify maps an error to its kind and the detail safe to show. Errors
// not recognized here are internal and their text is not shown.
func classify(err error) (kind, string) {
	var (
		bad     *badRequest
		invalid *reports.InvalidError
	)
	switch {
	case errors.Is(err, errWrongPassword):
		// A person signing in, not a script missing its token: say only why.
		return kindUnauthorized, errWrongPassword.Error()
	case errors.Is(err, errEnded):
		return kindUnauthorized, errEnded.Error()
	case errors.Is(err, errUnauthorized):
		return kindUnauthorized, err.Error()
	case errors.Is(err, errForbidden), errors.Is(err, policy.ErrNotApprover):
		return kindForbidden, err.Error()
	case errors.As(err, &bad):
		return kindBadRequest, bad.Error()
	case errors.Is(err, ledger.ErrTooLarge), errors.Is(err, ledger.ErrBadCursor), errors.Is(err, vuln.ErrBadCursor), errors.Is(err, vuln.ErrInvalidReport), errors.Is(err, vuln.ErrInvalidVEX):
		return kindBadRequest, err.Error()
	case errors.Is(err, identity.ErrInvalid):
		return kindBadRequest, err.Error()
	case errors.Is(err, policy.ErrInvalid), errors.Is(err, policy.ErrInvalidApproval), errors.Is(err, policy.ErrInvalidWaiver):
		return kindBadRequest, err.Error()
	case errors.Is(err, identity.ErrNotFound), errors.Is(err, ledger.ErrNotArchived), errors.Is(err, policy.ErrNotFound), errors.Is(err, vuln.ErrNotFound):
		return kindNotFound, err.Error()
	case errors.As(err, &invalid), errors.Is(err, reports.ErrNoStorage):
		return kindBadRequest, err.Error()
	case errors.Is(err, reports.ErrNotFound):
		return kindNotFound, err.Error()
	case errors.Is(err, identity.ErrExists):
		return kindConflict, err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return kindUnavailable, "the request took too long; try again"
	}
	return kindInternal, ""
}

// badRequest is a malformed request, as the generated code reports it.
type badRequest struct{ err error }

func (b *badRequest) Error() string { return b.err.Error() }
func (b *badRequest) Unwrap() error { return b.err }

// problems writes problem responses and logs what is worth logging.
type problems struct{ log *slog.Logger }

// write sends err as a problem. Internal errors are logged with the
// request's context; their text never reaches the client.
func (p problems) write(w http.ResponseWriter, r *http.Request, err error) {
	k, detail := classify(err)
	if k == kindInternal {
		p.log.ErrorContext(r.Context(), "api request failed", "method", r.Method, "path", r.URL.Path, obs.KeyErr, err)
		detail = "the control plane logged the error"
	}
	var invalid *policy.InvalidError
	if errors.As(err, &invalid) {
		p.send(w, k, "the policy has "+plural(len(invalid.Problems), "problem"), invalid.Problems...)
		return
	}
	p.send(w, k, detail)
}

func (p problems) send(w http.ResponseWriter, k kind, detail string, each ...string) {
	if k == kindUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="airlock"`)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(k.status)
	body := gen.Problem{Type: ProblemBase + k.slug, Title: k.title, Status: k.status}
	if detail != "" {
		body.Detail = &detail
	}
	if len(each) > 0 {
		body.Errors = &each
	}
	_ = json.NewEncoder(w).Encode(body) // The status is sent; a failed body write has no remedy.
}
