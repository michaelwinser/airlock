package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

func newWhy(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "why <purl@version>",
		Short: "Explain what the policy does to a package version",
		Long: "why reconstructs a refusal or an admission: the decision on the version, the rules that matched\n" +
			"in each mode with their evidence, every change to it, the snapshot revision from which edges\n" +
			"enforce it, and any cooldown that applies. Every refusal a client sees names this command.",
		Example: "  airlockctl why pkg:npm/left-pad@1.3.0",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetPackageWhyWithResponse(cmd.Context(), args[0])
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, whyText(resp.JSON200))
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func whyText(w *gen.Why) string {
	var b bytes.Buffer
	if w.Decision == nil {
		fmt.Fprintf(&b, "%s has no decision: the control plane has not seen this version.\n"+
			"On its first fetch, the edge applies the policy's admission rules to it.\n", w.Purl)
	} else {
		b.WriteString(decisionText(&gen.DecisionDetail{Decision: *w.Decision, History: w.History}))
		if w.Snapshot != nil {
			fmt.Fprintf(&b, "\nEdges enforce this from snapshot revision %d (issued %s).\n", w.Snapshot.Revision, w.Snapshot.IssuedAt.UTC().Format(time.RFC3339))
		} else {
			b.WriteString("\nNot in a snapshot yet: edges enforce it once the next one is issued, within a poll interval.\n")
		}
	}
	if len(w.Cooldown) > 0 {
		b.WriteString("\nCOOLDOWN\n")
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "RULE\tMODE\tAGE")
		for _, a := range w.Cooldown {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", a.Rule, a.Mode, a.Age)
		}
		_ = tw.Flush()
		b.WriteString("Enforce rules hide versions younger than their age from the package manager's metadata.\n")
	}
	return b.String()
}
