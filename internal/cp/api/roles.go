package api

import (
	"context"
	"fmt"

	"github.com/michaelwinser/airlock/internal/cp/identity"
)

// anyApprover stands for "an approver of some group": the operation then
// checks the group itself (policy.ApprovalDecision.MayDecide).
const anyApprover identity.Role = "approver:*"

// roles is the least role each operation needs from a person (ADR-0020,
// DESIGN §10). An operation missing here is the admin token's alone, as
// are edge routes; TestRolesCoverEveryOperation keeps the table whole.
var roles = map[string]identity.Role{
	"GET /v1/status":                            identity.RoleViewer,
	"GET /v1/settings":                          identity.RoleViewer,
	"GET /v1/policies":                          identity.RoleViewer,
	"GET /v1/policies/{name}":                   identity.RoleViewer,
	"GET /v1/approvals":                         identity.RoleViewer,
	"GET /v1/approvals/{id}":                    identity.RoleViewer,
	"GET /v1/waivers":                           identity.RoleViewer,
	"GET /v1/waivers/{id}":                      identity.RoleViewer,
	"GET /v1/decisions/{decision}":              identity.RoleViewer,
	"GET /v1/packages/{purl}/decision":          identity.RoleViewer,
	"GET /v1/packages/{purl}/why":               identity.RoleViewer,
	"GET /v1/packages/{purl}/users":             identity.RoleViewer,
	"GET /v1/projects":                          identity.RoleViewer,
	"GET /v1/projects/{project}":                identity.RoleViewer,
	"GET /v1/projects/{project}/usage":          identity.RoleViewer,
	"GET /v1/projects/{project}/builds":         identity.RoleViewer,
	"GET /v1/projects/{project}/sbom":           identity.RoleViewer,
	"GET /v1/builds/{build}":                    identity.RoleViewer,
	"GET /v1/builds/{build}/sbom":               identity.RoleViewer,
	"GET /v1/anomalies":                         identity.RoleViewer,
	"GET /v1/edges":                             identity.RoleViewer,
	"GET /v1/ledger/archive":                    identity.RoleViewer,
	"GET /v1/findings":                          identity.RoleViewer,
	"GET /v1/advisories/{advisory}":             identity.RoleViewer,
	"GET /v1/vex":                               identity.RoleViewer,
	"GET /v1/vex/{id}":                          identity.RoleViewer,
	"GET /v1/reports":                           identity.RoleViewer,
	"GET /v1/reports/{name}":                    identity.RoleViewer,
	"GET /v1/me":                                identity.RoleViewer,
	"DELETE /v1/sessions/current":               identity.RoleViewer,
	"POST /v1/approvals":                        identity.RoleDeveloper,
	"POST /v1/policies:dryRun":                  identity.RoleDeveloper,
	"GET /v1/exports":                           identity.RoleDeveloper, // Exports carry the data itself.
	"GET /v1/exports/{id}":                      identity.RoleDeveloper,
	"POST /v1/exports":                          identity.RoleDeveloper,
	"POST /v1/approvals:decide":                 anyApprover,
	"PUT /v1/policies/{name}":                   identity.RolePolicyAdmin,
	"DELETE /v1/policies/{name}":                identity.RolePolicyAdmin,
	"POST /v1/waivers":                          identity.RolePolicyAdmin,
	"POST /v1/waivers/{id}/revoke":              identity.RolePolicyAdmin,
	"POST /v1/vex":                              identity.RolePolicyAdmin,
	"POST /v1/vex/{id}/revoke":                  identity.RolePolicyAdmin,
	"POST /v1/findings:ingest":                  identity.RolePolicyAdmin,
	"POST /v1/connectors/dtrack/sync":           identity.RolePolicyAdmin,
	"PATCH /v1/settings":                        identity.RoleAdmin,
	"POST /v1/projects":                         identity.RoleAdmin,
	"POST /v1/edges":                            identity.RoleAdmin,
	"POST /v1/edges/{edge}/tokens":              identity.RoleAdmin,
	"POST /v1/ledger/archive/{month}/rehydrate": identity.RoleAdmin,
}

// personMay reports whether u may call the operation pattern names.
func personMay(u identity.User, pattern string) bool {
	want, ok := roles[pattern]
	switch {
	case !ok:
		return false
	case want == anyApprover:
		return u.Approves(nil)
	}
	return u.Can(want)
}

// attributed is the name an action is recorded under: a signed-in person
// is who they signed in as, so by, which the API asks for, must be their
// name; for the admin token by is as given (asserted, as before M9b).
func attributed(ctx context.Context, by string) (string, error) {
	who := principalOf(ctx)
	if who.kind != principalUser {
		return by, nil
	}
	if by != "" && by != who.name {
		return "", &badRequest{fmt.Errorf("signed in as %s, so by must be %s (or empty): what you do is recorded under your sign-in", who.name, who.name)}
	}
	return who.name, nil
}

// approverCheck is how a decision checks the approver's groups: a person
// must hold the role for one of the request's groups; the admin token
// may decide any.
func approverCheck(ctx context.Context) func(groups []string) bool {
	who := principalOf(ctx)
	if who.kind != principalUser {
		return nil
	}
	return who.user.Approves
}
