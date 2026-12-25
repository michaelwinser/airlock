package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/michaelwinser/airlock/internal/cp/audit"
	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store/query"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	"github.com/michaelwinser/airlock/internal/shared/secret"
)

var _ identity.Sessions = (*Store)(nil)

// StartSession implements identity.Sessions.
func (s *Store) StartSession(ctx context.Context, user string, ttl time.Duration) (identity.Session, secret.String, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return identity.Session{}, secret.String{}, fmt.Errorf("session token: %w", err)
	}
	plain := identity.SessionTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	id, uid, err := s.newID()
	if err != nil {
		return identity.Session{}, secret.String{}, err
	}
	now := s.now()
	sess := identity.Session{ID: id, User: user, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := query.New(tx).InsertSession(ctx, query.InsertSessionParams{
			ID: uid, Hash: hash(plain), UserName: user, CreatedAt: ts(now), ExpiresAt: ts(sess.ExpiresAt),
		}); err != nil {
			return fmt.Errorf("insert session: %w", err)
		}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: "user:" + user, Action: "session.start", Target: "user:" + user,
			After: map[string]any{"session_id": id, "expires_at": sess.ExpiresAt}, // Never the token (CODE-SEC-1).
		})
	})
	if err != nil {
		return identity.Session{}, secret.String{}, err //nolint:wrapcheck // Wrapped above.
	}
	return sess, secret.New(plain), nil
}

// SessionByToken implements identity.Sessions.
func (s *Store) SessionByToken(ctx context.Context, token string) (identity.Session, error) {
	if !strings.HasPrefix(token, identity.SessionTokenPrefix) {
		return identity.Session{}, identity.ErrUnauthenticated
	}
	row, err := query.New(s.pool).LiveSession(ctx, query.LiveSessionParams{Hash: hash(token), Now: ts(s.now())})
	if err != nil {
		return identity.Session{}, readErr(err, identity.ErrUnauthenticated, "read session")
	}
	return identity.Session{ID: postgres.ULID(row.ID), User: row.UserName, CreatedAt: row.CreatedAt.Time.UTC(), ExpiresAt: row.ExpiresAt.Time.UTC()}, nil
}

// EndSession implements identity.Sessions.
func (s *Store) EndSession(ctx context.Context, sess identity.Session) error {
	uid, err := postgres.UUID(sess.ID)
	if err != nil {
		return fmt.Errorf("session id: %w", err)
	}
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := query.New(tx).EndSession(ctx, query.EndSessionParams{ID: uid, At: ts(now)}); err != nil {
			return fmt.Errorf("end session: %w", err)
		}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: "user:" + sess.User, Action: "session.end", Target: "user:" + sess.User,
			After: map[string]string{"session_id": sess.ID},
		})
	})
	return err //nolint:wrapcheck // Wrapped above.
}
