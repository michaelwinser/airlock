package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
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

// touchEvery limits last_used_at writes to one per token per interval:
// edges authenticate on every batch.
const touchEvery = time.Minute

var errNoEdge = fmt.Errorf("edge %w", identity.ErrNotFound)

// CreateEdge implements identity.Service.
func (s *Store) CreateEdge(ctx context.Context, actor, name string) (identity.Edge, error) {
	if err := checkEdgeName(name); err != nil {
		return identity.Edge{}, err
	}
	_, uid, err := s.newID()
	if err != nil {
		return identity.Edge{}, err
	}
	now := s.now()
	var e identity.Edge
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		row, err := query.New(tx).InsertEdge(ctx, query.InsertEdgeParams{ID: uid, Name: name, CreatedAt: ts(now)})
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("edge %q is %w", name, identity.ErrExists)
		}
		if err != nil {
			return fmt.Errorf("insert edge: %w", err)
		}
		e = identity.Edge{ID: postgres.ULID(row.ID), Name: row.Name, CreatedAt: row.CreatedAt.Time.UTC()}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: now, Actor: actor, Action: "edge.create", Target: "edge:" + name, After: e,
		})
	})
	if err != nil {
		return identity.Edge{}, err //nolint:wrapcheck // Sentinels pass through; others are wrapped above.
	}
	return e, nil
}

// checkEdgeName: 1 to 63 lowercase letters, digits and hyphens, starting
// with a letter, so a name is safe in a hostname, a file name and a log.
func checkEdgeName(name string) error {
	ok := len(name) >= 1 && len(name) <= 63 && name[0] >= 'a' && name[0] <= 'z'
	for i := 0; ok && i < len(name); i++ {
		c := name[i]
		ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
	}
	if !ok {
		return fmt.Errorf("%w edge name %q: use 1 to 63 lowercase letters, digits and hyphens, starting with a letter", identity.ErrInvalid, name)
	}
	return nil
}

// Edges implements identity.Service.
func (s *Store) Edges(ctx context.Context, after string, limit int) ([]identity.Edge, error) {
	rows, err := query.New(s.pool).ListEdges(ctx, query.ListEdgesParams{After: after, MaxRows: pageSize(limit)})
	if err != nil {
		return nil, fmt.Errorf("list edges: %w", err)
	}
	out := make([]identity.Edge, len(rows))
	for i, r := range rows {
		out[i] = identity.Edge{ID: postgres.ULID(r.ID), Name: r.Name, CreatedAt: r.CreatedAt.Time.UTC(), LastUsedAt: tsPtr(r.LastUsedAt)}
	}
	return out, nil
}

// IssueEdgeToken implements identity.Service.
func (s *Store) IssueEdgeToken(ctx context.Context, actor, name string) (identity.Token, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return identity.Token{}, fmt.Errorf("token: %w", err)
	}
	plain := identity.EdgeTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	tokenID, uid, err := s.newID()
	if err != nil {
		return identity.Token{}, err
	}
	t := identity.Token{ID: tokenID, Secret: secret.New(plain), CreatedAt: s.now()}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		edge, err := q.EdgeByName(ctx, name)
		if err != nil {
			return readErr(err, errNoEdge, "read edge")
		}
		if err := q.InsertToken(ctx, query.InsertTokenParams{ID: uid, PrincipalID: edge.ID, Hash: hash(plain), CreatedAt: ts(t.CreatedAt)}); err != nil {
			return fmt.Errorf("insert token: %w", err)
		}
		return audit.Write(ctx, tx, audit.Entry{
			ID: s.ids.New(), At: t.CreatedAt, Actor: actor, Action: "edge.token.issue", Target: "edge:" + name,
			After: map[string]string{"token_id": tokenID}, // Never the secret (CODE-SEC-1).
		})
	})
	if err != nil {
		return identity.Token{}, err //nolint:wrapcheck // Sentinels pass through; others are wrapped above.
	}
	return t, nil
}

// AuthenticateEdge implements identity.Service.
func (s *Store) AuthenticateEdge(ctx context.Context, token string) (identity.Edge, error) {
	if !strings.HasPrefix(token, identity.EdgeTokenPrefix) {
		return identity.Edge{}, identity.ErrUnauthenticated
	}
	q := query.New(s.pool)
	row, err := q.TokenPrincipal(ctx, hash(token))
	if err != nil {
		return identity.Edge{}, readErr(err, identity.ErrUnauthenticated, "authenticate")
	}
	if row.Kind != "edge" {
		return identity.Edge{}, identity.ErrUnauthenticated
	}
	now := s.now()
	last := tsPtr(row.LastUsedAt)
	if last == nil || now.Sub(*last) >= touchEvery {
		if err := q.TouchToken(ctx, query.TouchTokenParams{ID: row.TokenID, LastUsedAt: ts(now)}); err != nil {
			return identity.Edge{}, fmt.Errorf("record token use: %w", err)
		}
		last = &now
	}
	return identity.Edge{ID: postgres.ULID(row.ID), Name: row.Name, CreatedAt: row.CreatedAt.Time.UTC(), LastUsedAt: last}, nil
}

// hash is how tokens are stored: random 256-bit tokens need no slow hash.
func hash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}
