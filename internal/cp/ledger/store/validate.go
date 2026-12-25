package store

import (
	"fmt"
	"strings"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/postgres"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
)

// Limits on what an edge reports. Times are checked against the control
// plane's clock: a spool can hold events through a long outage, but not
// longer than the hot tier keeps them, and never from the future beyond
// clock skew.
const (
	maxAge     = 90 * 24 * time.Hour
	maxSkew    = time.Hour
	maxField   = 2048 // package URLs, versions, file names, request IDs
	maxAgentUA = 512  // user agents are truncated, not refused
)

// validate splits events, refusing those older than oldest, into rows to record and rejections, counting
// repeated IDs within the batch as duplicates.
func validate(events []ledger.Event, now time.Time, oldest time.Duration) ([]row, ledger.Result) {
	var res ledger.Result
	rows := make([]row, 0, len(events))
	seen := make(map[string]bool, len(events))
	for _, e := range events {
		if seen[e.ID] {
			res.Duplicates++
			continue
		}
		uid, err := postgres.UUID(e.ID)
		if err != nil {
			res.Rejected = append(res.Rejected, ledger.Rejection{ID: e.ID, Reason: "id is not a ULID"})
			continue
		}
		if reason := check(e, now, oldest); reason != "" {
			res.Rejected = append(res.Rejected, ledger.Rejection{ID: e.ID, Reason: reason})
			continue
		}
		seen[e.ID] = true
		e.At = e.At.UTC().Truncate(time.Microsecond) // As PostgreSQL stores it, so a resend matches.
		if len(e.UserAgent) > maxAgentUA {
			e.UserAgent = strings.ToValidUTF8(e.UserAgent[:maxAgentUA], "")
		}
		rows = append(rows, row{Event: e, uid: uid})
	}
	return rows, res
}

// check returns why an event is invalid, or "".
func check(e ledger.Event, now time.Time, oldest time.Duration) string {
	switch {
	case e.At.IsZero():
		return "at is missing"
	case e.At.Before(now.Add(-oldest)):
		return fmt.Sprintf("at %s is older than the hot ledger keeps (%s)", e.At.Format(time.RFC3339), oldest)
	case e.At.After(now.Add(maxSkew)):
		return fmt.Sprintf("at %s is in the future; check the edge's clock", e.At.Format(time.RFC3339))
	case e.Ecosystem == "" || len(e.Ecosystem) > 32:
		return "ecosystem is missing"
	case e.Kind != "artifact" && e.Kind != "metadata" && e.Kind != "other":
		return fmt.Sprintf("kind %q is not artifact, metadata or other", e.Kind)
	case e.Cache != ledger.CacheHit && e.Cache != ledger.CacheMiss && e.Cache != ledger.CacheUnknown:
		return fmt.Sprintf("cache %q is not hit, miss or unknown", e.Cache)
	case e.Status < 100 || e.Status > 599:
		return fmt.Sprintf("status %d is not an HTTP status", e.Status)
	case e.Bytes < 0 || e.DurationMS < 0:
		return "bytes and duration_ms cannot be negative"
	case e.Kind == "artifact" && (e.Package == "" || e.Version == ""):
		return "an artifact needs a package and a version"
	}
	for name, v := range map[string]string{"package": e.Package, "version": e.Version, "filename": e.Filename, "request_id": e.RequestID} {
		if len(v) > maxField {
			return fmt.Sprintf("%s is longer than %d bytes", name, maxField)
		}
	}
	if e.Identity != "" {
		if _, err := shared.Parse(e.Identity); err != nil {
			return "identity: " + err.Error()
		}
	}
	return ""
}
