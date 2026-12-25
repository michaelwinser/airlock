package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// fakePeople is a users file and session store in memory.
type fakePeople struct {
	mu       sync.Mutex
	users    map[string]identity.User
	password map[string]string
	sessions map[string]identity.Session // by token
	n        int
}

func (f *fakePeople) Check(name, pw string) (identity.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.users[name]; ok && f.password[name] == pw {
		return u, nil
	}
	return identity.User{}, identity.ErrUnauthenticated
}

func (f *fakePeople) User(name string) (identity.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.users[name]; ok {
		return u, nil
	}
	return identity.User{}, identity.ErrNotFound
}

func (f *fakePeople) StartSession(_ context.Context, user string, ttl time.Duration) (identity.Session, secret.String, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	tok := identity.SessionTokenPrefix + strings.Repeat("x", f.n)
	s := identity.Session{ID: "s" + tok, User: user, CreatedAt: t0, ExpiresAt: t0.Add(ttl)}
	f.sessions[tok] = s
	return s, secret.New(tok), nil
}

func (f *fakePeople) SessionByToken(_ context.Context, tok string) (identity.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.sessions[tok]; ok {
		return s, nil
	}
	return identity.Session{}, identity.ErrUnauthenticated
}

func (f *fakePeople) EndSession(_ context.Context, s identity.Session) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for tok, x := range f.sessions {
		if x.ID == s.ID {
			delete(f.sessions, tok)
		}
	}
	return nil
}

func postAs(t *testing.T, h http.Handler, path, authz, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestSessions(t *testing.T) {
	t.Parallel()
	pp := &fakePeople{
		users: map[string]identity.User{
			"vera":  {Name: "vera", Roles: []identity.Role{identity.RoleViewer}},
			"alice": {Name: "alice", Roles: []identity.Role{identity.ApproverRole("security")}},
		},
		password: map[string]string{"vera": "vera's password", "alice": "alice's password"},
		sessions: map[string]identity.Session{},
	}
	ids := &identitytest.Fake{}
	h := api.Handler(api.Options{
		Version: "v-test", AdminToken: secret.New(token), Database: fakeDB{version: 2}, Identity: ids,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Accounts: pp, Sessions: pp, SessionTTL: time.Hour,
	})
	signIn := func(name, pw string) *httptest.ResponseRecorder {
		return postAs(t, h, "/v1/sessions", "", `{"name":"`+name+`","password":"`+pw+`"}`)
	}

	// A person is told only why, not how to send an API token.
	if p := decode[gen.Problem](t, signIn("vera", "wrong"), 401); p.Detail == nil || *p.Detail != "wrong name or password" {
		t.Errorf("wrong password: %+v", p)
	}
	if w := signIn("nobody", "vera's password"); w.Code != 401 {
		t.Errorf("unknown user: %d", w.Code)
	}
	if w := postAs(t, h, "/v1/sessions", "", `{"name":"vera","password":"vera's password","admin":true}`); w.Code != 400 {
		t.Errorf("unknown field: %d", w.Code)
	}
	s := decode[gen.Session](t, signIn("vera", "vera's password"), 201)
	if s.User != "vera" || len(s.Roles) != 1 || s.Roles[0] != "viewer" || !s.ExpiresAt.Equal(t0.Add(time.Hour)) || !strings.HasPrefix(s.Token, "als_") {
		t.Errorf("session %+v", s)
	}
	vera := "Bearer " + s.Token

	me := decode[gen.Me](t, do(t, h, http.MethodGet, "/v1/me", vera), 200)
	if me.Kind != gen.MeKindUser || me.Name != "vera" || me.ExpiresAt == nil {
		t.Errorf("me %+v", me)
	}
	if w := do(t, h, http.MethodGet, "/v1/projects", vera); w.Code != 200 {
		t.Errorf("a viewer reads projects: %d %s", w.Code, w.Body)
	}
	if w := postAs(t, h, "/v1/projects", vera, `{"path":"team/x"}`); w.Code != 403 ||
		!strings.Contains(w.Body.String(), "vera cannot POST /v1/projects with roles viewer") {
		t.Errorf("a viewer creates a project: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/v1/dataplane/snapshot", vera); w.Code != 403 {
		t.Errorf("a person reads the snapshot: %d", w.Code)
	}

	// Signed out, the token is refused.
	if w := do(t, h, http.MethodDelete, "/v1/sessions/current", vera); w.Code != 204 {
		t.Fatalf("sign out: %d %s", w.Code, w.Body)
	}
	if p := decode[gen.Problem](t, do(t, h, http.MethodGet, "/v1/me", vera), 401); p.Detail == nil || *p.Detail != "the session has ended or expired; sign in again" {
		t.Errorf("after sign-out: %+v", p)
	}

	// Removed from the users file, a live session stops working.
	a := decode[gen.Session](t, signIn("alice", "alice's password"), 201)
	pp.mu.Lock()
	delete(pp.users, "alice")
	pp.mu.Unlock()
	if w := do(t, h, http.MethodGet, "/v1/me", "Bearer "+a.Token); w.Code != 401 {
		t.Errorf("removed user: %d", w.Code)
	}

	// The admin token is not a session, and is admin.
	if w := do(t, h, http.MethodDelete, "/v1/sessions/current", "Bearer "+token); w.Code != 400 {
		t.Errorf("admin sign-out: %d", w.Code)
	}
	if me := decode[gen.Me](t, do(t, h, http.MethodGet, "/v1/me", "Bearer "+token), 200); me.Kind != gen.MeKindAdmin || me.Roles[0] != "admin" {
		t.Errorf("admin me %+v", me)
	}
}

func TestSignInOff(t *testing.T) {
	t.Parallel()
	h := handlerWith(&identitytest.Fake{})
	if w := postAs(t, h, "/v1/sessions", "", `{"name":"a","password":"b"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "auth.users_file") {
		t.Errorf("sign-in off: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, http.MethodGet, "/v1/me", "Bearer als_whatever"); w.Code != 401 {
		t.Errorf("a session token with sign-in off: %d", w.Code)
	}
}
