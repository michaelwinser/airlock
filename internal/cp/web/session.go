package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// cookieName holds the session token.
const cookieName = "airlock_session"

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) } //nolint:wrapcheck // The caller decides.

// csrfFor is the CSRF token of the session token tok: an HMAC, so it is
// tied to the session and needs no storage.
func csrfFor(tok string) string {
	m := hmac.New(sha256.New, []byte(tok))
	m.Write([]byte("airlock web csrf"))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// viewer is who a page is for.
type viewer struct {
	Name      string
	Roles     []string
	ExpiresAt time.Time
	CSRF      string
}

// Has reports whether the person holds role exactly.
func (v viewer) Has(role string) bool {
	for _, r := range v.Roles {
		if r == role {
			return true
		}
	}
	return false
}

type viewerKey struct{}

func viewerOf(ctx context.Context) viewer {
	v, _ := ctx.Value(viewerKey{}).(viewer)
	return v
}

// signedIn admits requests with a live session, checks the CSRF token of
// every POST, and puts the person in the context; others go to sign in.
func (u *UI) signedIn(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil || c.Value == "" {
			http.Redirect(w, r, "/ui/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), tokenKey{}, c.Value)
		resp, err := u.api.GetMeWithResponse(ctx)
		if err != nil {
			u.fail(w, r, err)
			return
		}
		if err := check(resp.StatusCode(), resp.Body, http.StatusOK); err != nil {
			u.fail(w, r, err)
			return
		}
		me := resp.JSON200
		if me.Kind != gen.MeKindUser {
			clearSession(w)
			u.pages.status(w, r, http.StatusForbidden, "Not a person's session", "Sign in with an account from the users file.")
			return
		}
		v := viewer{Name: me.Name, Roles: me.Roles, CSRF: csrfFor(c.Value)}
		if me.ExpiresAt != nil {
			v.ExpiresAt = *me.ExpiresAt
		}
		if r.Method == http.MethodPost && !hmac.Equal([]byte(r.PostFormValue("csrf")), []byte(v.CSRF)) {
			u.pages.status(w, r, http.StatusForbidden, "Form expired", "This form is from another session. Go back, reload the page and try again.")
			return
		}
		next(w, r.WithContext(context.WithValue(ctx, viewerKey{}, v)))
	})
}

func (u *UI) loginPage(w http.ResponseWriter, r *http.Request) {
	u.pages.render(w, r, http.StatusOK, "login", page{Title: "Sign in", Data: loginData{Next: safeNext(r.URL.Query().Get("next"))}})
}

type loginData struct {
	Next, Name, Error string
}

func (u *UI) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	name, pw, next := r.PostFormValue("name"), r.PostFormValue("password"), safeNext(r.PostFormValue("next"))
	resp, err := u.api.CreateSessionWithResponse(r.Context(), gen.CreateSessionJSONRequestBody{Name: name, Password: pw})
	if err != nil {
		u.fail(w, r, err)
		return
	}
	if err := check(resp.StatusCode(), resp.Body, http.StatusCreated); err != nil {
		u.pages.render(w, r, http.StatusUnauthorized, "login", page{Title: "Sign in", Data: loginData{Next: next, Name: name, Error: err.Error()}})
		return
	}
	s := resp.JSON201
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: s.Token, Path: Prefix, Expires: s.ExpiresAt,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (u *UI) logout(w http.ResponseWriter, r *http.Request) {
	resp, err := u.api.EndSessionWithResponse(r.Context())
	if err == nil {
		err = check(resp.StatusCode(), resp.Body, http.StatusNoContent)
	}
	if err != nil {
		u.fail(w, r, err)
		return
	}
	clearSession(w)
	http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: Prefix, MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}
