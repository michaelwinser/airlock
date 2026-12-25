package cli

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

func newStatus(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the control plane's state",
		Long:  "status shows the control plane's version and the state of its database.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetStatusWithResponse(cmd.Context())
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if resp.JSON200 == nil {
				return errNoBody
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body)) // The API's JSON, unmodified (CODE-CLI-2).
			}
			st := resp.JSON200
			db := "ok"
			if !st.Database.Ok {
				db = "UNREACHABLE"
			}
			return writeOut(env.Stdout, fmt.Sprintf("Control plane  %s  (version %s)\nDatabase       %s, schema version %d\n",
				c.server, st.Version, db, st.Database.SchemaVersion)+statusDetail(st))
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

// retentionNote says what the retention settings do so far (M9a).
func retentionNote(r gen.Retention) string {
	if r.HotDays == 0 {
		return "nothing leaves PostgreSQL"
	}
	return "older months move to the archive: airlockctl ledger archive"
}

// statusDetail is the ledger's retention and the edges, when reported.
func statusDetail(st *gen.Status) string {
	var b strings.Builder
	if st.Ledger != nil {
		r := st.Ledger.Retention
		fmt.Fprintf(&b, "Retention      hot %s, archive %s, daily %s, builds %s, summary %s (%s)\n",
			days(r.HotDays), days(r.ArchiveDays), days(r.DailyDays), days(r.BuildsDays), days(r.SummaryDays), retentionNote(r))
	}
	b.WriteString(jobsLine(st.Jobs))
	b.WriteString(vulnLines(st.Vuln))
	if st.Edges == nil {
		return b.String()
	}
	if len(*st.Edges) == 0 {
		b.WriteString("Edges          none; add one with airlockctl edge create\n")
		return b.String()
	}
	for i, e := range *st.Edges {
		label := ""
		if i == 0 {
			label = "Edges"
		}
		seen := "never delivered events"
		if e.LastSeenAt != nil {
			seen = "last delivered " + stamp(*e.LastSeenAt)
		}
		fmt.Fprintf(&b, "%-15s%s, %s\n", label, e.Name, seen)
	}
	return b.String()
}

// jobsLine summarizes the background jobs, naming the kinds with dead
// jobs: those failed for the last time and need an operator.
func jobsLine(jobs *[]gen.JobStatus) string {
	if jobs == nil {
		return ""
	}
	var queued, dead int64
	var failed []string
	for _, j := range *jobs {
		queued += j.Queued
		dead += j.Dead
		if j.Dead > 0 {
			failed = append(failed, fmt.Sprintf("%s %d", j.Kind, j.Dead))
		}
	}
	line := fmt.Sprintf("Jobs           %d queued, %d failed", queued, dead)
	if len(failed) > 0 {
		line += " (" + strings.Join(failed, ", ") + "; see the control plane's log)"
	}
	return line + "\n"
}

// vulnLines shows the advisory count and each feed: when it last synced,
// or why it is failing.
func vulnLines(v *gen.VulnStatus) string {
	if v == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Advisories     %d from OSV\n", v.Advisories)
	for _, f := range v.Feeds {
		state := "not synced yet"
		if f.SyncedAt != nil {
			state = "synced " + stamp(*f.SyncedAt)
		}
		if f.LastError != nil {
			state += "; last attempt FAILED: " + *f.LastError
		}
		fmt.Fprintf(&b, "%-15s%s %s\n", "", f.Ecosystem, state)
	}
	return b.String()
}

func days(n int64) string {
	if n == 0 {
		return "forever"
	}
	return fmt.Sprintf("%dd", n)
}
