package store

import (
	"context"
	"fmt"
	"math"

	"github.com/michaelwinser/airlock/internal/cp/vuln/store/query"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

// OpenAdvisories returns, per version, the advisories of its open
// findings, as policy rules see them (DESIGN §7.4). Every advisory of a
// group is there, so a rule matching any of a vulnerability's IDs or
// aliases sees it. Versions without open findings are absent.
func (s *Store) OpenAdvisories(ctx context.Context, versionIDs []int64) (map[int64][]rules.Advisory, error) {
	rows, err := query.New(s.pool).OpenAdvisoriesOf(ctx, versionIDs)
	if err != nil {
		return nil, fmt.Errorf("read advisories of %d versions: %w", len(versionIDs), err)
	}
	out := map[int64][]rules.Advisory{}
	for _, r := range rows {
		a := rules.Advisory{ID: r.ID, Aliases: r.Aliases, Severity: r.Severity, Withdrawn: r.Withdrawn}
		if a.Aliases == nil {
			a.Aliases = []string{}
		}
		if r.CvssScore.Valid {
			a.CVSS = math.Round(float64(r.CvssScore.Float32)*10) / 10 // stored as real; scores have one decimal
		}
		out[r.VersionID] = append(out[r.VersionID], a)
	}
	return out, nil
}
