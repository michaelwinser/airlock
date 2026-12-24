package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"strings"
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
			return writeOut(env.Stdout, whyText(resp.JSON200, env.now()))
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func whyText(w *gen.Why, now time.Time) string {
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
	b.WriteString(cooldownText(w, now))
	b.WriteString(scansText(w))
	return b.String()
}

// cooldownText says when the version was published and when it leaves
// cooldown, or what lifted it.
func cooldownText(w *gen.Why, now time.Time) string {
	var b strings.Builder
	if w.PublishedAt != nil {
		fmt.Fprintf(&b, "Published %s.\n", w.PublishedAt.UTC().Format(time.RFC3339))
	}
	switch {
	case w.CooldownLifted != nil && *w.CooldownLifted == gen.WhyCooldownLiftedApproved:
		b.WriteString("Cooldown is lifted: an approver approved this version.\n")
	case w.CooldownLifted != nil:
		b.WriteString("Cooldown is lifted: a waiver of an age rule covers this version (airlockctl waiver list).\n")
	case w.CooldownUntil == nil:
		if w.PublishedAt == nil && slices.ContainsFunc(w.Cooldown, func(a gen.AgeRule) bool { return a.Mode == gen.AgeRuleModeEnforce }) {
			b.WriteString("The publish time is not known yet; the engine reads it from the registry when it applies cooldown.\n")
		}
	case w.CooldownUntil.After(now):
		fmt.Fprintf(&b, "In cooldown until %s (in %s). To use it sooner: airlockctl request %s --reason ...\n",
			w.CooldownUntil.UTC().Format(time.RFC3339), w.CooldownUntil.Sub(now).Round(time.Minute), w.Purl)
	default:
		fmt.Fprintf(&b, "Out of cooldown since %s.\n", w.CooldownUntil.UTC().Format(time.RFC3339))
	}
	return b.String()
}

// scansText lists scanners' verdicts on the version's artifact.
func scansText(w *gen.Why) string {
	if w.Scans == nil || len(*w.Scans) == 0 {
		return rescansText(w)
	}
	var b bytes.Buffer
	b.WriteString("\nSCANS (newest first)\n")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "AT\tSCANNER\tOUTCOME\tREASON")
	for _, v := range *w.Scans {
		reason := v.Reason
		if reason == "" {
			reason = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", v.At.UTC().Format(time.RFC3339), v.Scanner, v.Outcome, reason)
		for _, f := range v.Findings {
			_, _ = fmt.Fprintf(tw, "\t\t\t- %s\n", strings.TrimSpace(strings.Join([]string{deref(f.Severity), deref(f.Title), deref(f.Description)}, " ")))
		}
	}
	_ = tw.Flush()
	if refusing := refusingScanners(*w.Scans); len(refusing) > 0 {
		fmt.Fprintf(&b, "Its artifact is refused: the latest verdict of %s refused it. Edges scan it again on each fetch, "+
			"since a refused artifact is not cached, until every scanner passes it.\n", strings.Join(refusing, ", "))
	} else {
		b.WriteString("A scanner's fail or error refuses the artifact on its first fetch; a refused artifact is not cached, so the next fetch is scanned again.\n")
	}
	return b.String() + rescansText(w)
}

// rescansText is the scans the version's scan rules are waiting for.
func rescansText(w *gen.Why) string {
	if w.Rescans == nil || len(*w.Rescans) == 0 {
		return ""
	}
	var b bytes.Buffer
	b.WriteString("\nRESCANS REQUESTED\n")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SCANNER\tRULE\tSINCE")
	for _, r := range *w.Rescans {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Scanner, r.Rule, r.RequestedAt.UTC().Format(time.RFC3339))
	}
	_ = tw.Flush()
	b.WriteString("An edge that has served the artifact has the scanner scan it again; its verdict decides the version.\n")
	return b.String()
}

// refusingScanners are the scanners whose latest verdict (verdicts are
// newest first) failed or erred.
func refusingScanners(vs []gen.ScanVerdict) []string {
	var seen, out []string
	for _, v := range vs {
		if slices.Contains(seen, v.Scanner) {
			continue
		}
		seen = append(seen, v.Scanner)
		if v.Outcome != gen.Pass {
			out = append(out, v.Scanner)
		}
	}
	return out
}
