package cli

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

func newReport(env Env) *cobra.Command {
	var (
		sf                            serverFlags
		output, project, since, until string
	)
	cmd := &cobra.Command{
		Use:   "report [name]",
		Short: "Run a report from the catalog, or list them",
		Long: "Reports are tables computed now from the control plane's data: usage by project and ecosystem,\n" +
			"version drift, the pending queue's age, exposure over time and blocked fetches. With no name,\n" +
			"lists them and the flags each takes.",
		Example: "  airlockctl report\n  airlockctl report version-drift --project team-a/payments-api\n" +
			"  airlockctl report exposure --since 2026-12-01 -o json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			if len(args) == 0 {
				return listReports(cmd.Context(), env, c, output)
			}
			params := &gen.GetReportParams{Project: optional(project), Since: optional(since), Until: optional(until)}
			resp, err := c.GetReportWithResponse(cmd.Context(), args[0], params)
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, renderReport(*resp.JSON200))
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "only this project, by path or prj_ ID (reports that take it)")
	cmd.Flags().StringVar(&since, "since", "", "from this date, YYYY-MM-DD (UTC); each report has a default")
	cmd.Flags().StringVar(&until, "until", "", "to this date, YYYY-MM-DD, inclusive (reports that take it)")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func listReports(ctx context.Context, env Env, c *apiClient, output string) error {
	resp, err := c.ListReportsWithResponse(ctx)
	if err != nil {
		return callError(c.server, err)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return apiError(c.server, resp.StatusCode(), resp.Body)
	}
	if output == "json" {
		return writeOut(env.Stdout, string(resp.Body))
	}
	return writeOut(env.Stdout, describeReports(resp.JSON200.Items))
}

func describeReports(items []gen.ReportInfo) string {
	var b strings.Builder
	for _, r := range items {
		flags := "no flags"
		if len(r.Params) > 0 {
			flags = "--" + strings.Join(r.Params, ", --")
		}
		fmt.Fprintf(&b, "%s: %s (%s)\n  %s\n", r.Name, r.Title, flags, r.Description)
	}
	return b.String()
}

// renderReport prints a report's title, window and table.
func renderReport(r gen.Report) string {
	var b strings.Builder
	b.WriteString(r.Title)
	if r.Project != nil {
		b.WriteString(", " + *r.Project)
	}
	if r.Since != nil && r.Until != nil {
		fmt.Fprintf(&b, ", %s to %s", r.Since.Format(time.DateOnly), r.Until.Format(time.DateOnly))
	}
	b.WriteString("\n")
	if len(r.Rows) == 0 {
		b.WriteString("Nothing to report.\n")
		return b.String()
	}
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	heads := make([]string, len(r.Columns))
	for i, c := range r.Columns {
		heads[i] = strings.ToUpper(c.Name)
	}
	_, _ = fmt.Fprintln(tw, strings.Join(heads, "\t"))
	for _, row := range r.Rows {
		cells := make([]string, len(row))
		for i, v := range row {
			cells[i] = cell(v)
		}
		_, _ = fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	_ = tw.Flush() // Writes to a strings.Builder never fail.
	return b.String()
}

// cell renders one value as JSON decoded it.
func cell(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case string:
		if x == "" {
			return "-"
		}
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case []any:
		parts := make([]string, len(x))
		for i, p := range x {
			parts[i] = cell(p)
		}
		if len(parts) == 0 {
			return "-"
		}
		return strings.Join(parts, ", ")
	}
	return fmt.Sprint(v)
}
