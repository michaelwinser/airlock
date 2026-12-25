package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
)

// FR-9.5: approvals and waivers in the UI. Each form posts here; the
// API decides whether the person may (their roles, the request's
// groups), and a refusal is shown with its reason. Success returns to the
// page the form was on, saying what was done.

func (u *UI) actionRoutes() {
	u.mux.Handle("POST /ui/approvals/decide", u.signedIn(u.decide))
	u.mux.Handle("POST /ui/approvals/request", u.signedIn(u.requestApproval))
	u.mux.Handle("GET /ui/waivers", u.signedIn(u.waivers))
	u.mux.Handle("POST /ui/waivers", u.signedIn(u.addWaiver))
	u.mux.Handle("POST /ui/waivers/{id}/revoke", u.signedIn(u.revokeWaiver))
}

// done returns to the form's page, under /ui/, saying what happened.
func done(w http.ResponseWriter, r *http.Request, what string) {
	back := safeNext(r.PostFormValue("back"))
	sep := "?"
	if strings.Contains(back, "?") {
		sep = "&"
	}
	http.Redirect(w, r, back+sep+"done="+url.QueryEscape(what), http.StatusSeeOther)
}

func (u *UI) decide(w http.ResponseWriter, r *http.Request) {
	purl, reason := r.PostFormValue("purl"), strings.TrimSpace(r.PostFormValue("reason"))
	d := gen.ApprovalDecisionDecisionApprove
	verb := "Approved"
	if r.PostFormValue("decision") == "deny" {
		d, verb = gen.ApprovalDecisionDecisionDeny, "Denied"
	}
	resp, err := u.api.DecideApprovalWithResponse(r.Context(), gen.DecideApprovalJSONRequestBody{
		Purl: purl, Decision: d, By: viewerOf(r.Context()).Name, Reason: opt(reason),
	})
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusOK)
	}
	if err != nil {
		u.refused(w, r, err)
		return
	}
	done(w, r, verb+" "+purl+". Builds can fetch it once edges have the new snapshot, within seconds.")
}

func (u *UI) requestApproval(w http.ResponseWriter, r *http.Request) {
	purl := r.PostFormValue("purl")
	resp, err := u.api.RequestApprovalWithResponse(r.Context(), gen.RequestApprovalJSONRequestBody{
		Purl: purl, By: viewerOf(r.Context()).Name, Reason: strings.TrimSpace(r.PostFormValue("reason")),
	})
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusOK)
	}
	if err != nil {
		u.refused(w, r, err)
		return
	}
	done(w, r, "Asked for approval of "+purl+".")
}

func (u *UI) waivers(w http.ResponseWriter, r *http.Request) {
	resp, err := u.api.ListWaiversWithResponse(r.Context(), &gen.ListWaiversParams{})
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusOK)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	u.pages.render(w, r, http.StatusOK, "waivers", page{Title: "Waivers", Nav: "waivers", Data: resp.JSON200.Items})
}

func (u *UI) addWaiver(w http.ResponseWriter, r *http.Request) {
	purl := r.PostFormValue("purl")
	days, err := parseDays(r.PostFormValue("days"))
	if err != nil {
		u.refused(w, r, &apiError{status: http.StatusBadRequest, detail: err.Error()})
		return
	}
	rules := strings.FieldsFunc(r.PostFormValue("rules"), func(c rune) bool { return c == ',' || c == ' ' })
	resp, err := u.api.AddWaiverWithResponse(r.Context(), gen.AddWaiverJSONRequestBody{
		Purl: purl, Rules: rules, Reason: strings.TrimSpace(r.PostFormValue("reason")), By: viewerOf(r.Context()).Name,
		ExpiresAt: u.clock.Now().UTC().Add(time.Duration(days) * 24 * time.Hour),
	})
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusCreated)
	}
	if err != nil {
		u.refused(w, r, err)
		return
	}
	done(w, r, fmt.Sprintf("Waived %s for %s, for %d days.", strings.Join(rules, ", "), purl, days))
}

func parseDays(s string) (int, error) {
	var n int
	if _, err := fmt.Sscan(strings.TrimSpace(s), &n); err != nil || n < 1 || n > 365 {
		return 0, fmt.Errorf("a waiver lasts 1 to 365 days, not %q", s)
	}
	return n, nil
}

func (u *UI) revokeWaiver(w http.ResponseWriter, r *http.Request) {
	resp, err := u.api.RevokeWaiverWithResponse(r.Context(), r.PathValue("id"), gen.RevokeWaiverJSONRequestBody{By: viewerOf(r.Context()).Name})
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusOK)
	}
	if err != nil {
		u.refused(w, r, err)
		return
	}
	done(w, r, "Revoked the waiver; the policy decides those versions again.")
}

// refused shows an action the API refused, with a way back.
func (u *UI) refused(w http.ResponseWriter, r *http.Request, err error) {
	ae, ok := err.(*apiError) //nolint:errorlint // check returns it unwrapped.
	if !ok || ae.status == http.StatusUnauthorized {
		u.fail(w, r, err)
		return
	}
	u.pages.render(w, r, ae.status, "refused", page{Title: "Not done", Data: refusedData{Detail: ae.detail, Back: safeNext(r.PostFormValue("back"))}})
}

type refusedData struct{ Detail, Back string }

// The forms a person sees follow their roles, as the API's checks do
// (internal/cp/api/roles.go); the API still decides.

func (v viewer) user() identity.User {
	u := identity.User{Name: v.Name}
	for _, s := range v.Roles {
		if r, err := identity.ParseRole(s); err == nil {
			u.Roles = append(u.Roles, r)
		}
	}
	return u
}

// CanDecide reports whether the person approves for one of groups.
func (v viewer) CanDecide(groups []string) bool { return v.user().Approves(groups) }

// CanRequest reports whether the person may ask for approvals.
func (v viewer) CanRequest() bool { return v.user().Can(identity.RoleDeveloper) }

// CanWaive reports whether the person may add and revoke waivers.
func (v viewer) CanWaive() bool { return v.user().Can(identity.RolePolicyAdmin) }
