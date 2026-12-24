package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

func newPolicyDryRun(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		name   string
	)
	cmd := &cobra.Command{
		Use:   "dry-run <file>",
		Short: "Show what applying a policy document would change",
		Long: "dry-run evaluates every version in the catalog under the policies in force, and under them with\n" +
			"this document in place of the policy of its name, and lists each version whose decision would\n" +
			"change, with the projects that used it in the last 30 days. Nothing is applied.",
		Example: "  airlockctl policy dry-run deploy/examples/policy/starter.yaml",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			src, name, err := readPolicy(args[0], name)
			if err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.DryRunPolicyWithResponse(cmd.Context(), gen.DryRunPolicyJSONRequestBody{Name: name, Source: src})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, dryRunText(resp.JSON200))
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	cmd.Flags().StringVar(&name, "name", "", "evaluate under this name instead of the file's metadata.name")
	return cmd
}

func dryRunText(r *gen.PolicyDryRun) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "policy %s would change %d of %d catalog versions\n", r.Policy, r.Total, r.Versions)
	if len(r.Changes) == 0 {
		return b.String()
	}
	b.WriteString("\n")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "VERSION\tNOW\tAFTER\tRULES\tPROJECTS (30 DAYS)")
	for _, c := range r.Changes {
		var rs []string
		for _, m := range c.After.Matches {
			rs = append(rs, m.Rule+" ("+string(m.Mode)+")")
		}
		projects := projectsText(c.Projects)
		if len(rs) == 0 {
			rs = []string{"-"}
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.Purl, outcomeText(c.Before), outcomeText(c.After), strings.Join(rs, ", "), projects)
	}
	_ = tw.Flush()
	if r.Truncated {
		fmt.Fprintf(&b, "\n(%d listed of %d; use -o json for the listed ones)\n", len(r.Changes), r.Total)
	}
	return b.String()
}

// outcomeText is a state, with the shadow state when it differs.
func outcomeText(o gen.Outcome) string {
	if string(o.ShadowState) != string(o.State) {
		return string(o.State) + " (monitor: " + string(o.ShadowState) + ")"
	}
	return string(o.State)
}

// shownProjects is how many projects a dry run's text names per version.
const shownProjects = 3

func projectsText(ps []string) string {
	switch {
	case len(ps) == 0:
		return "-"
	case len(ps) <= shownProjects:
		return strings.Join(ps, ", ")
	}
	return strings.Join(ps[:shownProjects], ", ") + fmt.Sprintf(" +%d more (-o json)", len(ps)-shownProjects)
}
