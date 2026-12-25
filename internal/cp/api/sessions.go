package api

import (
	"context"
	"errors"
	"time"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
)

var errWrongPassword = errors.New("wrong name or password")

// CreateSession implements gen.StrictServerInterface.
func (s *server) CreateSession(ctx context.Context, req gen.CreateSessionRequestObject) (gen.CreateSessionResponseObject, error) {
	if s.people.accounts == nil || s.people.sessions == nil {
		return nil, &badRequest{errors.New("sign-in is not configured on this control plane (auth.users_file)")}
	}
	u, err := s.people.accounts.Check(req.Body.Name, req.Body.Password)
	if errors.Is(err, identity.ErrUnauthenticated) {
		s.log.InfoContext(ctx, "sign-in refused", "user", req.Body.Name) // Never the password (CODE-SEC-1).
		return nil, errors.Join(errUnauthorized, errWrongPassword)
	}
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	sess, token, err := s.people.sessions.StartSession(ctx, u.Name, s.sessionTTL)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	s.log.InfoContext(ctx, "signed in", "user", u.Name)
	return gen.CreateSession201JSONResponse{Token: token.Reveal(), User: u.Name, Roles: roleStrings(u.Roles), ExpiresAt: sess.ExpiresAt}, nil
}

// EndSession implements gen.StrictServerInterface.
func (s *server) EndSession(ctx context.Context, _ gen.EndSessionRequestObject) (gen.EndSessionResponseObject, error) {
	who := principalOf(ctx)
	if who.kind != principalUser {
		return nil, &badRequest{errors.New("only a person's session token can be signed out; this is not one")}
	}
	if err := s.people.sessions.EndSession(ctx, who.session); err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.EndSession204Response{}, nil
}

// GetMe implements gen.StrictServerInterface.
func (s *server) GetMe(ctx context.Context, _ gen.GetMeRequestObject) (gen.GetMeResponseObject, error) {
	who := principalOf(ctx)
	switch who.kind {
	case principalUser:
		exp := who.session.ExpiresAt
		return gen.GetMe200JSONResponse{Kind: gen.MeKindUser, Name: who.name, Roles: roleStrings(who.user.Roles), ExpiresAt: &exp}, nil
	case principalEdge:
		return gen.GetMe200JSONResponse{Kind: gen.MeKindEdge, Name: who.name, Roles: []string{}}, nil
	}
	return gen.GetMe200JSONResponse{Kind: gen.MeKindAdmin, Name: principalAdmin, Roles: []string{string(identity.RoleAdmin)}}, nil
}

func roleStrings(roles []identity.Role) []string {
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = string(r)
	}
	return out
}

// defaultSessionTTL is auth.session_ttl's default.
const defaultSessionTTL = 12 * time.Hour
