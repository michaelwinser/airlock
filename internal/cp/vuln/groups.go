package vuln

import (
	"cmp"
	"slices"
	"time"
)

// OSV often reports one vulnerability under several IDs: a RUSTSEC and a
// GHSA advisory that alias each other and the same CVE, say. Airlock
// matches each advisory on its own, then groups the findings of one
// version whose advisories share an ID (their own or an alias),
// transitively, so reports and webhooks show each vulnerability once.

// Member is one finding of a version, for grouping.
type Member struct {
	FindingID string
	IDs       []string // its advisory's ID and aliases
}

// Group assigns the findings of one version to groups. members must be
// oldest first; each group is keyed by its oldest member's FindingID, so
// a group keeps its key as advisories join it. It returns each finding's
// group key.
func Group(members []Member) map[string]string {
	parent := make([]int, len(members))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	owner := map[string]int{} // an ID → the first member naming it
	for i, m := range members {
		for _, id := range m.IDs {
			j, ok := owner[id]
			if !ok {
				owner[id] = i
				continue
			}
			a, b := find(i), find(j)
			parent[max(a, b)] = min(a, b) // The older member is the root.
		}
	}
	out := make(map[string]string, len(members))
	for i, m := range members {
		out[m.FindingID] = members[find(i)].FindingID
	}
	return out
}

// Merge makes one report of a group's findings, which are all of one
// version. The primary advisory, whose summary and severity the report
// shows, is the best of the open members (all members, if none is open):
// the most severe, then one with a summary, then one with a CVSS score,
// then the lowest ID. Summary is its own summary or, if it has none,
// another member's. AlsoKnownAs lists every other ID the members name.
// The group is open if any member is; resolved, it was withdrawn only if
// every member was.
func Merge(groupID string, members []Report) Report {
	if len(members) == 0 {
		return Report{}
	}
	ms := slices.Clone(members)
	slices.SortFunc(ms, func(a, b Report) int {
		return cmp.Or(-cmp.Compare(rankState(a.State), rankState(b.State)), CompareAdvisories(a.Advisory, b.Advisory))
	})
	r := ms[0]
	r.ID = groupID
	r.Summary = r.Advisory.Summary
	if r.Advisory.Untitled || r.Summary == "" {
		for _, m := range ms {
			if !m.Advisory.Untitled && m.Advisory.Summary != "" {
				r.Summary = m.Advisory.Summary
				break
			}
		}
	}
	ids := map[string]bool{}
	sources := map[string]bool{}
	withdrawn := true
	for _, m := range ms {
		for _, src := range m.Sources {
			sources[src] = true
		}
		r.FirstSeen = earliest(r.FirstSeen, m.FirstSeen)
		r.FixedIn = cmp.Or(r.FixedIn, m.FixedIn)
		if m.ResolvedAt.After(r.ResolvedAt) {
			r.ResolvedAt = m.ResolvedAt
		}
		withdrawn = withdrawn && m.Reason == ReasonWithdrawn
		ids[m.Advisory.ID] = true
		for _, a := range m.Advisory.Aliases {
			ids[a] = true
		}
	}
	delete(ids, r.Advisory.ID)
	r.AlsoKnownAs = make([]string, 0, len(ids))
	for id := range ids {
		r.AlsoKnownAs = append(r.AlsoKnownAs, id)
	}
	slices.Sort(r.AlsoKnownAs)
	r.Sources = make([]string, 0, len(sources))
	for src := range sources {
		r.Sources = append(r.Sources, src)
	}
	slices.Sort(r.Sources)
	switch {
	case r.State == StateOpen:
		r.ResolvedAt, r.Reason = time.Time{}, ""
	case withdrawn:
		r.Reason = ReasonWithdrawn
	default:
		r.Reason = ReasonNotAffected
	}
	return r
}

// CompareAdvisories orders advisories best first, for choosing the one a
// group shows: the most severe, then one with a summary of its own (over one
// made from its details), then one with a CVSS score, then the lowest ID.
func CompareAdvisories(a, b AdvisorySummary) int {
	return cmp.Or(
		-cmp.Compare(SeverityRank(a.Severity), SeverityRank(b.Severity)),
		-cmp.Compare(titled(a), titled(b)),
		-cmp.Compare(has(a.CVSS != nil), has(b.CVSS != nil)),
		cmp.Compare(a.ID, b.ID),
	)
}

// titled ranks an advisory's own summary over one made from its details,
// and that over none.
func titled(a AdvisorySummary) int {
	switch {
	case a.Summary == "":
		return 0
	case a.Untitled:
		return 1
	default:
		return 2
	}
}

func rankState(s string) int { return has(s == StateOpen) }

func has(b bool) int {
	if b {
		return 1
	}
	return 0
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}
