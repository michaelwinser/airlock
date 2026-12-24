package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
	"github.com/michaelwinser/airlock/internal/shared/rules"
)

func newWaiver(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "waiver",
		Short: "Add, list and revoke waivers",
		Long: "A waiver is a justified, expiring exception to named rules, for one version or for every version of\n" +
			"a package. While it is in force the rules it names do not count against what it covers; waiving an\n" +
			"age rule lifts cooldown. When it expires or is revoked, the policy decides again.",
	}
	cmd.AddCommand(newWaiverAdd(env), newWaiverList(env), newWaiverRevoke(env))
	return cmd
}

func newWaiverAdd(env Env) *cobra.Command {
	var (
		sf      serverFlags
		output  string
		as      string
		reason  string
		expires string
		rs      []string
	)
	cmd := &cobra.Command{
		Use:   "add <purl[@version]>",
		Short: "Waive rules for a version, or every version of a package, until a time",
		Example: "  airlockctl waiver add pkg:npm/left-pad@1.3.0 --rule org/deny-critical --expires 30d --reason \"not reachable\"\n" +
			"  airlockctl waiver add pkg:npm/@acme/vendored --rule org/cooldown --expires 2027-03-31 --reason \"our fork\"",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			name, err := env.as(as)
			if err != nil {
				return err
			}
			if strings.TrimSpace(reason) == "" || len(rs) == 0 || expires == "" {
				return usagef("waiver add needs --rule, --expires and --reason")
			}
			at, err := expiry(expires, env.now())
			if err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.AddWaiverWithResponse(cmd.Context(), gen.WaiverCreate{Purl: args[0], Rules: rs, Reason: reason, By: name, ExpiresAt: at})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusCreated || resp.JSON201 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			w := resp.JSON201
			return writeOut(env.Stdout, fmt.Sprintf("%s waives %s for %s until %s\n", w.Id, strings.Join(w.Rules, ", "), w.Purl, w.ExpiresAt.UTC().Format(time.RFC3339)))
		},
	}
	asFlag(cmd, &as)
	cmd.Flags().StringVar(&reason, "reason", "", "why (required)")
	cmd.Flags().StringVar(&expires, "expires", "", "when it ends: a duration such as 30d or 12h, or a date such as 2027-03-31 (at most 365d)")
	cmd.Flags().StringArrayVar(&rs, "rule", nil, "a rule to waive, policy/rule (repeat for several)")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

// expiry reads --expires: a duration from now, a date (the end of that
// day, UTC) or a time.
func expiry(s string, now time.Time) (time.Time, error) {
	if d, err := rules.ParseDuration(s); err == nil {
		return now.Add(d), nil
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.Add(24*time.Hour - time.Second), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, usagef("--expires %q: want a duration such as 30d, a date such as 2027-03-31, or an RFC 3339 time", s)
}

func newWaiverList(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		all    bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List waivers in force (--all for expired and revoked ones too)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.ListWaiversWithResponse(cmd.Context(), &gen.ListWaiversParams{All: &all})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, waiversText(resp.JSON200.Items))
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include expired and revoked waivers")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func waiversText(ws []gen.Waiver) string {
	if len(ws) == 0 {
		return "no waivers\n"
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tCOVERS\tRULES\tSTATE\tEXPIRES\tBY\tREASON")
	for _, w := range ws {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", w.Id, w.Purl, strings.Join(w.Rules, ", "), w.State,
			w.ExpiresAt.UTC().Format(time.RFC3339), w.CreatedBy, w.Reason)
	}
	_ = tw.Flush()
	return b.String()
}

func newWaiverRevoke(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		as     string
	)
	cmd := &cobra.Command{
		Use:   "revoke <waiver-id>",
		Short: "Take a waiver out of force",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			name, err := env.as(as)
			if err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.RevokeWaiverWithResponse(cmd.Context(), args[0], gen.WaiverRevoke{By: name})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, fmt.Sprintf("%s revoked by %s\n", resp.JSON200.Id, name))
		},
	}
	asFlag(cmd, &as)
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}
