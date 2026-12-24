package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Outcome is what the gateway did with a request: a closed set, used as the
// request log's outcome and as a metric label (ARCH-OBS-2).
type Outcome string

// Outcomes.
const (
	OutcomeForwarded       Outcome = "forwarded"            // sent to the engine
	OutcomeNoIdentity      Outcome = "no_identity"          // 401: no credential
	OutcomeInvalidIdentity Outcome = "invalid_identity"     // 401: credential present but not a valid identity
	OutcomeUnregistered    Outcome = "unregistered_project" // 403: project not registered, and registration is required
	OutcomeNotFound        Outcome = "not_found"            // 404: path outside the allowlist
	OutcomeMethod          Outcome = "method_not_allowed"
	OutcomeUpstreamError   Outcome = "upstream_error" // 502: engine unreachable or malformed
	OutcomeClientClosed    Outcome = "client_closed"  // client went away; nothing written
	OutcomeBuild           Outcome = "build"          // a build endpoint, answered by the edge (ADR-0016)
)

// Outcomes lists every outcome, for metric pre-registration.
func Outcomes() []Outcome {
	return []Outcome{
		OutcomeForwarded, OutcomeNoIdentity, OutcomeInvalidIdentity, OutcomeNotFound,
		OutcomeMethod, OutcomeUpstreamError, OutcomeClientClosed, OutcomeBuild,
	}
}

// refusal is one row of the refusal table.
type refusal struct {
	status int
	reason string // what is wrong; {detail} is replaced
	next   string // what to do; {ecosystem} is replaced
}

// refusals is the one place refusal statuses and messages are chosen
// (CODE-ERR-4). Messages follow ARCH-API-9: the reason, the request ID
// (added by refuse) and a next step.
var refusals = map[Outcome]refusal{
	OutcomeNoIdentity: {
		status: http.StatusUnauthorized,
		reason: "this request does not say which project it is for",
		next:   "every package fetch must name its project, as <project> or <project>~<build>, in the client's credentials. Print the configuration with: airlockctl setup {ecosystem} --project <project>",
	},
	OutcomeInvalidIdentity: {
		status: http.StatusUnauthorized,
		reason: "the identity in this request's credentials is not valid: {detail}",
		next:   "use <project> or <project>~<build>, for example payments-api~build-123. Print the configuration with: airlockctl setup {ecosystem} --project <project>",
	},
	OutcomeUnregistered: {
		status: http.StatusForbidden,
		reason: "project \"{detail}\" is not registered, and this airlock accepts only registered projects",
		next:   "check the project name in the client's credentials for a typo. If it is a new project, register it with: airlockctl project create {detail}",
	},
	OutcomeNotFound: {
		status: http.StatusNotFound,
		reason: "airlock serves no packages at this path",
		next:   "package paths start with /npm/, /pypi/, /go/, /cargo/ or /gem/. Print a client configuration with: airlockctl setup <ecosystem> --project <project>",
	},
	OutcomeMethod: {
		status: http.StatusMethodNotAllowed,
		reason: "airlock serves packages for download only, and this request used {detail}",
		next:   "use GET or HEAD. Publishing goes through your first-party registry, not airlock",
	},
	OutcomeUpstreamError: {
		status: http.StatusBadGateway,
		reason: "the package service behind airlock is unavailable",
		next:   "retry shortly; if it persists, report this request ID to the airlock operators",
	},
}

// refuse writes the refusal for outcome. detail fills the reason; eco
// fills the next step. npm shows the "error" field of a JSON body, and Go
// and Cargo print a text body, so npm gets JSON and everyone else text.
func (g *Gateway) refuse(w http.ResponseWriter, outcome Outcome, requestID, eco, detail string) {
	rf, ok := refusals[outcome]
	if !ok { // Not reachable: every refusing outcome has a row. Fail closed.
		rf = refusals[OutcomeUpstreamError]
	}
	status := rf.status
	if eco == "npm" && status == http.StatusUnauthorized {
		// npm replaces the body of any 401 with a canned "incorrect or
		// missing password" message, but shows a 403's "error" field. npm
		// sends its token unprompted, so it needs no 401 challenge.
		status = http.StatusForbidden
	}
	if eco == "" {
		eco = "<ecosystem>"
	}
	next := strings.ReplaceAll(strings.ReplaceAll(rf.next, "{ecosystem}", eco), "{detail}", detail)
	msg := fmt.Sprintf("airlock: %s (request %s). Next: %s. Help: %s",
		strings.ReplaceAll(rf.reason, "{detail}", detail), requestID, next, g.helpURL)

	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	switch {
	case status == http.StatusUnauthorized:
		// Cargo answers a 401 by retrying with its token; the challenge also
		// lets interactive clients prompt.
		h.Set("WWW-Authenticate", `Basic realm="airlock"`)
	case outcome == OutcomeMethod:
		h.Set("Allow", "GET, HEAD")
	}
	if eco == "npm" {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg}) // The client went away; nothing to do.
		return
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	//nolint:gosec // G705: a text/plain body with nosniff, never rendered as HTML.
	_, _ = w.Write([]byte(strings.TrimSpace(msg) + "\n")) // The client went away; nothing to do.
}
