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
)

func newDecision(env Env) *cobra.Command {
	cmd := &cobra.Command{Use: "decision", Short: "Show the policy decisions on package versions"}
	var (
		sf     serverFlags
		output string
	)
	show := &cobra.Command{
		Use:   "show <decision-id | purl@version>",
		Short: "Show a decision, the rules that matched and its history",
		Long: "show prints the policy decision on a package version: its state (what edges enforce), its shadow\n" +
			"state (what monitor rules would do), the rules that matched with their evidence, and every change.\n" +
			"A refusal names its decision ID.",
		Example: "  airlockctl decision show d_01JG...\n  airlockctl decision show pkg:npm/left-pad@1.3.0",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			var (
				status int
				body   []byte
				detail *gen.DecisionDetail
			)
			if strings.HasPrefix(args[0], "pkg:") {
				resp, err := c.GetPackageDecisionWithResponse(cmd.Context(), args[0])
				if err != nil {
					return callError(c.server, err)
				}
				status, body, detail = resp.StatusCode(), resp.Body, resp.JSON200
			} else {
				resp, err := c.GetDecisionWithResponse(cmd.Context(), args[0])
				if err != nil {
					return callError(c.server, err)
				}
				status, body, detail = resp.StatusCode(), resp.Body, resp.JSON200
			}
			if status != http.StatusOK || detail == nil {
				return apiError(c.server, status, body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(body))
			}
			return writeOut(env.Stdout, decisionText(detail))
		},
	}
	sf.register(show)
	outputFlag(show, &output)
	cmd.AddCommand(show)
	return cmd
}

func decisionText(d *gen.DecisionDetail) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s  %s", d.Decision.Purl, strings.ToUpper(string(d.Decision.State)))
	if string(d.Decision.ShadowState) != string(d.Decision.State) {
		fmt.Fprintf(&b, "  (monitor rules would make it %s)", d.Decision.ShadowState)
	}
	fmt.Fprintf(&b, "\ndecision %s, last changed %s\n\n", d.Decision.Id, d.Decision.UpdatedAt.UTC().Format(time.RFC3339))
	b.WriteString(matchesText(d.Decision.Matches))
	b.WriteString("\nHISTORY\n")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, e := range d.History {
		change := "created " + string(e.ToState)
		if e.FromState != nil {
			change = string(*e.FromState) + " -> " + string(e.ToState)
			if *e.FromState == gen.DecisionEventFromState(e.ToState) {
				change = string(e.ToState) + ", rules changed"
			}
		}
		if e.FromShadowState != nil && string(*e.FromShadowState) != string(e.ToShadowState) {
			change += fmt.Sprintf("; monitor %s -> %s", *e.FromShadowState, e.ToShadowState)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t(%s)\n", e.At.UTC().Format(time.RFC3339), change, e.Cause)
	}
	_ = tw.Flush()
	return b.String()
}

func matchesText(ms []gen.RuleMatch) string {
	if len(ms) == 0 {
		return "no rule matched\n"
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "RULE\tMODE\tEFFECT\tEVIDENCE")
	for _, m := range ms {
		ev := strings.Join(m.Evidence, ", ")
		if m.Error != nil {
			ev = "could not be evaluated: " + *m.Error
		}
		if ev == "" {
			ev = "-"
		}
		effect := string(m.Effect)
		if m.Effect == gen.RuleMatchEffectRequire {
			effect = "approval"
		}
		if m.Satisfied != nil {
			effect += " (" + string(*m.Satisfied) + ")"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Rule, m.Mode, effect, ev)
	}
	_ = tw.Flush()
	return b.String()
}
