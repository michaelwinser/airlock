package id_test

import (
	"testing"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	"github.com/michaelwinser/airlock/internal/shared/id"
)

func TestULIDIsMonotonicAndTimestamped(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	g := id.NewULID(clocktest.New(start))
	prev := ""
	for range 1000 {
		s := g.New()
		u, err := ulid.ParseStrict(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		if got := ulid.Time(u.Time()); !got.Equal(start) {
			t.Fatalf("timestamp %v, want %v", got, start)
		}
		if s <= prev {
			t.Fatalf("%q not after %q", s, prev)
		}
		prev = s
	}
}
