//go:build integration

package store_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/store"
	"github.com/michaelwinser/airlock/internal/cp/postgres/pgtest"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

func TestSessions(t *testing.T) {
	pool, _ := pgtest.New(t)
	clk := clocktest.New(t0)
	s := store.New(pool, clk, id.NewULID(clk))
	ctx := t.Context()

	sess, tok, err := s.StartSession(ctx, "alice", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok.Reveal(), identity.SessionTokenPrefix) || len(tok.Reveal()) < 40 || !sess.ExpiresAt.Equal(sess.CreatedAt.Add(time.Hour)) || sess.CreatedAt.Sub(t0) > time.Microsecond {
		t.Errorf("session %+v, token of %d characters", sess, len(tok.Reveal()))
	}
	got, err := s.SessionByToken(ctx, tok.Reveal())
	if err != nil || got != sess {
		t.Errorf("by token: %+v %v; want %+v", got, err, sess)
	}
	var stored int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.sessions WHERE hash = convert_to($1, 'UTF8')`, tok.Reveal()).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("the token itself is stored: %d %v", stored, err)
	}
	for _, bad := range []string{"als_nope", "alk_edge_x", tok.Reveal() + "x"} {
		if _, err := s.SessionByToken(ctx, bad); !errors.Is(err, identity.ErrUnauthenticated) {
			t.Errorf("%q: %v", bad, err)
		}
	}

	// Ended, it is refused; a second session is not.
	other, tok2, err := s.StartSession(ctx, "alice", time.Hour)
	if err != nil || other.ID == sess.ID {
		t.Fatalf("second: %+v %v", other, err)
	}
	if err := s.EndSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByToken(ctx, tok.Reveal()); !errors.Is(err, identity.ErrUnauthenticated) {
		t.Errorf("ended: %v", err)
	}
	if _, err := s.SessionByToken(ctx, tok2.Reveal()); err != nil {
		t.Errorf("the other session: %v", err)
	}
	// Expired, it is refused.
	clk.Advance(time.Hour)
	if _, err := s.SessionByToken(ctx, tok2.Reveal()); !errors.Is(err, identity.ErrUnauthenticated) {
		t.Errorf("expired: %v", err)
	}

	var actions string
	if err := pool.QueryRow(ctx, `SELECT string_agg(action || ' ' || actor, ', ' ORDER BY id) FROM audit.log`).Scan(&actions); err != nil ||
		actions != "session.start user:alice, session.start user:alice, session.end user:alice" {
		t.Errorf("audit: %q %v", actions, err)
	}
}
