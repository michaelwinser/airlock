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
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

func newLedger(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ledger",
		Short: "The ledger's retention, its archive, and rehydrating archived months",
		Long: "Raw usage events stay in PostgreSQL for ledger.hot. With it set, the archive sweep moves each\n" +
			"month that ended longer ago than that to storage as Parquet, verified before it is dropped\n" +
			"(docs/archive.md). The usage summary and build manifests keep answering who used what.",
	}
	cmd.AddCommand(newLedgerRetention(env), newLedgerArchive(env), newLedgerRehydrate(env))
	return cmd
}

func getArchive(ctx context.Context, env Env, sf serverFlags) (*gen.LedgerArchive, []byte, error) {
	c, err := sf.client(env)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.GetLedgerArchiveWithResponse(ctx)
	if err != nil {
		return nil, nil, callError(c.server, err)
	}
	if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
		return nil, nil, apiError(c.server, resp.StatusCode(), resp.Body)
	}
	return resp.JSON200, resp.Body, nil
}

func newLedgerRetention(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "retention",
		Short: "Show how long each ledger tier keeps data (set in the control plane's configuration)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			a, body, err := getArchive(cmd.Context(), env, sf)
			if err != nil {
				return err
			}
			if output == "json" {
				return writeOut(env.Stdout, string(body))
			}
			r := a.Retention
			var b strings.Builder
			tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "TIER\tKEEPS\tSETTING\tWHAT")
			_, _ = fmt.Fprintf(tw, "hot\t%s\tledger.hot\traw events in PostgreSQL; older months move to the archive\n", days(r.HotDays))
			_, _ = fmt.Fprintf(tw, "archive\t%s\tledger.archive\tarchived months (not yet pruned)\n", days(r.ArchiveDays))
			_, _ = fmt.Fprintf(tw, "daily\t%s\tledger.daily\tdaily rollups (not yet pruned)\n", days(r.DailyDays))
			_, _ = fmt.Fprintf(tw, "builds\t%s\tledger.builds\tbuild manifests (not yet pruned)\n", days(r.BuildsDays))
			_, _ = fmt.Fprintf(tw, "summary\t%s\tledger.summary\twho used what (not yet pruned)\n", days(r.SummaryDays))
			_ = tw.Flush() // Writes to a strings.Builder never fail.
			fmt.Fprintf(&b, "%d month(s) archived; see airlockctl ledger archive\n", len(a.Months))
			return writeOut(env.Stdout, b.String())
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func newLedgerArchive(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "archive",
		Short: "List the archived months and their rehydrated copies",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			a, body, err := getArchive(cmd.Context(), env, sf)
			if err != nil {
				return err
			}
			if output == "json" {
				return writeOut(env.Stdout, string(body))
			}
			if len(a.Months) == 0 {
				return writeOut(env.Stdout, fmt.Sprintf("No archived months (ledger.hot is %s).\n", days(a.Retention.HotDays)))
			}
			var b strings.Builder
			tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "MONTH\tROWS\tBYTES\tARCHIVED\tSHA256\tREHYDRATED")
			for _, m := range a.Months {
				_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\t%s\n", m.Month, m.Rows, m.Bytes, m.ArchivedAt.UTC().Format(time.RFC3339), m.Sha256[:min(12, len(m.Sha256))], rehydratedCell(m.Rehydrated))
			}
			_ = tw.Flush() // Writes to a strings.Builder never fail.
			return writeOut(env.Stdout, b.String())
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func rehydratedCell(r *gen.Rehydration) string {
	if r == nil {
		return "-"
	}
	switch r.State {
	case gen.RehydrationStateReady:
		return fmt.Sprintf("%s (%d rows, until %s)", r.Table, deref(r.Rows), r.ExpiresAt.UTC().Format(time.DateOnly))
	case gen.RehydrationStateFailed:
		return "failed: " + deref(r.Error)
	}
	return string(r.State)
}

func newLedgerRehydrate(env Env) *cobra.Command {
	var (
		sf          serverFlags
		output, ttl string
		wait        bool
	)
	cmd := &cobra.Command{
		Use:   "rehydrate <YYYY-MM>",
		Short: "Load an archived month back into PostgreSQL, in its own table, for a while",
		Long: "Loads the month's archive file into ledger.rehydrated_YYYY_MM after checking it against what the\n" +
			"sweep recorded, for forensic queries with psql. Reports and exports do not read it. The table is\n" +
			"dropped when it expires (--ttl, 1 to 30 days); the archive keeps the month. Asking again extends it.",
		Example: "  airlockctl ledger rehydrate 2026-09 --ttl 3d --wait",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			d, err := rules.ParseDuration(ttl)
			if err != nil || d%(24*time.Hour) != 0 || d < 24*time.Hour || d > 30*24*time.Hour {
				return usagef("--ttl %q: want whole days, 1d to 30d", ttl)
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			n := int(d / (24 * time.Hour))
			resp, err := c.RehydrateMonthWithResponse(cmd.Context(), args[0], gen.RehydrateRequest{TtlDays: &n})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusAccepted || resp.JSON202 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			m := resp.JSON202
			if wait {
				if m, err = waitRehydrated(cmd.Context(), env, sf, args[0]); err != nil {
					return err
				}
			}
			if output == "json" {
				return writeJSON(env.Stdout, m)
			}
			return writeOut(env.Stdout, fmt.Sprintf("%s: %s\n", m.Month, rehydratedCell(m.Rehydrated)))
		},
	}
	cmd.Flags().StringVar(&ttl, "ttl", "7d", "how long to keep the table, 1d to 30d")
	cmd.Flags().BoolVar(&wait, "wait", false, "wait until the month is loaded")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func waitRehydrated(ctx context.Context, env Env, sf serverFlags, month string) (*gen.ArchiveSegment, error) {
	for {
		a, _, err := getArchive(ctx, env, sf)
		if err != nil {
			return nil, err
		}
		for _, m := range a.Months {
			if m.Month != month || m.Rehydrated == nil {
				continue
			}
			switch m.Rehydrated.State {
			case gen.RehydrationStateReady:
				return &m, nil
			case gen.RehydrationStateFailed:
				return nil, fmt.Errorf("rehydrating %s failed: %s", month, deref(m.Rehydrated.Error))
			}
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for %s: %w", month, ctx.Err())
		case <-time.After(exportPoll):
		}
	}
}
