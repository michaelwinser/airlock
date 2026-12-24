package api

import (
	"context"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/cp/identity"
)

// GetSettings implements gen.StrictServerInterface.
func (s *server) GetSettings(ctx context.Context, _ gen.GetSettingsRequestObject) (gen.GetSettingsResponseObject, error) {
	st, err := s.identity.Settings(ctx)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.GetSettings200JSONResponse(settingsOut(st)), nil
}

// UpdateSettings implements gen.StrictServerInterface.
func (s *server) UpdateSettings(ctx context.Context, req gen.UpdateSettingsRequestObject) (gen.UpdateSettingsResponseObject, error) {
	var u identity.SettingsUpdate
	if req.Body.Identity != nil {
		u.RequireRegisteredProject = req.Body.Identity.RequireRegisteredProject
	}
	st, err := s.identity.UpdateSettings(ctx, actor(ctx), u)
	if err != nil {
		return nil, err //nolint:wrapcheck // Mapped to a problem by classify.
	}
	return gen.UpdateSettings200JSONResponse(settingsOut(st)), nil
}

func settingsOut(st identity.Settings) gen.Settings {
	return gen.Settings{
		Identity:  gen.IdentitySettings{RequireRegisteredProject: st.RequireRegisteredProject},
		UpdatedAt: st.UpdatedAt,
	}
}
