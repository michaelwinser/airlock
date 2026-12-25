package store

import (
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
)

// TestHotWindow: with ledger.hot set, events older than it are refused,
// so the archive sweep never drops a month that can still get events.
func TestHotWindow(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	e := ledger.Event{
		ID: "01JG0000000000000000000001", At: now.Add(-40 * 24 * time.Hour), Ecosystem: "npm", Kind: "metadata",
		Cache: ledger.CacheHit, Status: 200,
	}
	s := &Store{}
	if reason := check(e, now, s.oldest()); reason != "" {
		t.Errorf("default window refused a 40-day-old event: %s", reason)
	}
	s.SetHot(30 * 24 * time.Hour)
	if reason := check(e, now, s.oldest()); !strings.Contains(reason, "older than the hot ledger keeps") {
		t.Errorf("30d window: %q", reason)
	}
	s.SetHot(365 * 24 * time.Hour)
	if s.oldest() != maxAge {
		t.Errorf("a long ledger.hot widened the window to %s", s.oldest())
	}
}
