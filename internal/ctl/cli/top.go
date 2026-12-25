package cli

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

// clearScreen moves the cursor home and clears the terminal.
const clearScreen = "\x1b[H\x1b[2J"

func newTop(env Env) *cobra.Command {
	var (
		sf       serverFlags
		interval time.Duration
		once     bool
	)
	cmd := &cobra.Command{
		Use:   "top",
		Short: "A live text dashboard: jobs, edges, today's usage, exposure, the pending queue and blocked fetches",
		Long: "top redraws every --interval from the control plane's API (status and the report catalog) until\n" +
			"interrupted. --once prints one frame and exits, for scripts.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if interval < time.Second {
				return usagef("--interval %s: at least 1s", interval)
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			return runTop(cmd.Context(), env, c, interval, once)
		},
	}
	cmd.Flags().DurationVar(&interval, "interval", 2*time.Second, "how often to redraw")
	cmd.Flags().BoolVar(&once, "once", false, "print one frame and exit")
	sf.register(cmd)
	return cmd
}

// runTop draws frames until ctx ends, or one with once.
func runTop(ctx context.Context, env Env, c *apiClient, interval time.Duration, once bool) error {
	for {
		frame, err := topFrame(ctx, env, c, interval, once)
		if err != nil {
			return err
		}
		if !once {
			frame = clearScreen + frame
		}
		if err := writeOut(env.Stdout, frame); err != nil {
			return err
		}
		if once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// topData is what one frame shows.
type topData struct {
	status                            *gen.Status
	usage, exposure, pending, blocked *gen.Report
	server                            string
	now                               time.Time
}

func topFrame(ctx context.Context, env Env, c *apiClient, interval time.Duration, once bool) (string, error) {
	d := topData{server: c.server, now: env.now().UTC()}
	st, err := c.GetStatusWithResponse(ctx)
	if err != nil {
		return "", callError(c.server, err)
	}
	if st.StatusCode() != http.StatusOK || st.JSON200 == nil {
		return "", apiError(c.server, st.StatusCode(), st.Body)
	}
	d.status = st.JSON200
	today := d.now.Format(time.DateOnly)
	for _, r := range []struct {
		name  string
		since *string
		into  **gen.Report
	}{
		{"usage-by-ecosystem", &today, &d.usage},
		{"exposure", &today, &d.exposure},
		{"pending-age", nil, &d.pending},
		{"blocked-fetches", &today, &d.blocked},
	} {
		resp, err := c.GetReportWithResponse(ctx, r.name, &gen.GetReportParams{Since: r.since})
		if err != nil {
			return "", callError(c.server, err)
		}
		if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
			return "", apiError(c.server, resp.StatusCode(), resp.Body)
		}
		*r.into = resp.JSON200
	}
	header := fmt.Sprintf("airlock top  %s (version %s)  %s UTC", d.server, d.status.Version, d.now.Format("2006-01-02 15:04:05"))
	if !once {
		header += fmt.Sprintf(", every %s (Ctrl-C to quit)", interval)
	}
	return header + "\n\n" + renderTop(d), nil
}

// renderTop draws a frame.
func renderTop(d topData) string {
	var b strings.Builder
	st := d.status
	db := "ok"
	if !st.Database.Ok {
		db = "UNREACHABLE"
	}
	fmt.Fprintf(&b, "Database       %s, schema version %d\n", db, st.Database.SchemaVersion)
	b.WriteString(jobsLine(st.Jobs))
	if st.Edges != nil {
		for i, e := range *st.Edges {
			label := ""
			if i == 0 {
				label = "Edges"
			}
			seen := "never delivered events"
			if e.LastSeenAt != nil {
				seen = "last delivered " + ago(d.now, *e.LastSeenAt)
			}
			fmt.Fprintf(&b, "%-15s%s, %s\n", label, e.Name, seen)
		}
	}
	b.WriteString("\nToday (UTC)\n")
	fmt.Fprintf(&b, "  Usage        %s\n", usageLine(d.usage))
	fmt.Fprintf(&b, "  Exposure     %s\n", exposureLine(d.exposure))
	fmt.Fprintf(&b, "  Pending      %s\n", pendingLine(d.pending, d.now))
	fmt.Fprintf(&b, "  Blocked      %s\n", blockedLine(d.blocked))
	if rows := d.blocked.Rows; len(rows) > 0 {
		b.WriteString("\nMost blocked today\n")
		tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "  PROJECT\tPACKAGE\tSTATUS\tFETCHES\tREASON")
		for _, r := range rows[:min(5, len(rows))] {
			v := reportRow(d.blocked, r)
			_, _ = fmt.Fprintf(tw, "  %s\t%s@%s\t%s\t%s\t%s\n", cell(v["project"]), cell(v["purl"]), cell(v["version"]), cell(v["status"]), cell(v["fetches"]), cell(v["reason"]))
		}
		_ = tw.Flush() // Writes to a strings.Builder never fail.
	}
	return b.String()
}

// reportRow is a row by column name.
func reportRow(r *gen.Report, row []any) map[string]any {
	out := make(map[string]any, len(row))
	for i, c := range r.Columns {
		if i < len(row) {
			out[c.Name] = row[i]
		}
	}
	return out
}

func num(v any) int64 {
	f, _ := v.(float64) // JSON numbers; anything else counts as 0.
	return int64(f)
}

func usageLine(r *gen.Report) string {
	projects := map[string]bool{}
	var versions int64
	for _, row := range r.Rows {
		v := reportRow(r, row)
		projects[cell(v["project"])] = true
		versions += num(v["versions"])
	}
	if len(projects) == 0 {
		return "nothing fetched yet"
	}
	return fmt.Sprintf("%d project(s) used %d version(s)", len(projects), versions)
}

func exposureLine(r *gen.Report) string {
	if len(r.Rows) == 0 {
		return "-"
	}
	v := reportRow(r, r.Rows[len(r.Rows)-1])
	return fmt.Sprintf("%d open finding(s), %d critical, %d high, in %d project(s)", num(v["open_findings"]), num(v["critical"]), num(v["high"]), num(v["projects"]))
}

func pendingLine(r *gen.Report, now time.Time) string {
	if len(r.Rows) == 0 {
		return "nothing waiting"
	}
	v := reportRow(r, r.Rows[0])
	since, _ := v["pending_since"].(string)
	oldest := cell(v["purl"]) + "@" + cell(v["version"])
	if t, err := time.Parse(time.RFC3339, since); err == nil {
		oldest += ", " + ago(now, t)
	}
	return fmt.Sprintf("%d waiting; oldest %s", len(r.Rows), oldest)
}

func blockedLine(r *gen.Report) string {
	var n int64
	for _, row := range r.Rows {
		n += num(reportRow(r, row)["fetches"])
	}
	if n == 0 {
		return "no fetches refused"
	}
	return fmt.Sprintf("%d fetch(es) refused", n)
}

// ago is how long before now t was, roughly.
func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}
