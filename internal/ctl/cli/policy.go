package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	gen "github.com/michaelwinser/airlock/api"
)

func newPolicy(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Apply and inspect policy documents",
		Long: "policy manages the org-wide policy documents edges enforce (DESIGN §7.4). A document is YAML;\n" +
			"deploy/examples/policy/starter.yaml is a starting point. Every document applied is in force.",
	}
	cmd.AddCommand(newPolicyApply(env), newPolicyList(env), newPolicyGet(env), newPolicyDelete(env), newPolicyDiff(env), newPolicyDryRun(env))
	return cmd
}

// readPolicy reads a policy file and the name it is applied under: name
// if given, else the file's metadata.name.
func readPolicy(path, name string) (string, string, error) {
	src, err := os.ReadFile(path) //nolint:gosec // G304: the user names the file.
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", "", usagef("%s does not exist", path)
		}
		return "", "", fmt.Errorf("read policy: %w", err)
	}
	if name == "" {
		var meta struct {
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
		}
		if err := yaml.Unmarshal(src, &meta); err != nil {
			return "", "", fmt.Errorf("%s: %w", path, err)
		}
		name = meta.Metadata.Name
	}
	if name == "" {
		return "", "", usagef("%s has no metadata.name: add one or pass --name", path)
	}
	return string(src), name, nil
}

func newPolicyApply(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		name   string
	)
	cmd := &cobra.Command{
		Use:   "apply <file>",
		Short: "Apply a policy document",
		Long: "apply compiles the document and puts it in force, audited as you. Edges enforce it within 60 s.\n" +
			"A document that does not compile is refused with every problem listed. A rule without a mode\n" +
			"is monitor: it records what it would do (airlockctl why) without refusing anything.",
		Example: "  airlockctl policy apply deploy/examples/policy/starter.yaml",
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
			resp, err := c.ApplyPolicyWithResponse(cmd.Context(), name, gen.ApplyPolicyJSONRequestBody{Source: src})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			p := resp.JSON200.Policy
			verb := "applied"
			if !resp.JSON200.Changed {
				verb = "unchanged"
			}
			return writeOut(env.Stdout, fmt.Sprintf("policy %s %s (revision %d)\n%s", p.Name, verb, p.Revision, rulesText(p.Rules)))
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	cmd.Flags().StringVar(&name, "name", "", "apply under this name instead of the file's metadata.name")
	return cmd
}

func rulesText(rs []gen.Rule) string {
	if len(rs) == 0 {
		return "no rules\n"
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "RULE\tEFFECT\tMODE\tSTAGES\tWHEN")
	for _, r := range rs {
		effect := string(r.Effect)
		if r.Age != nil {
			if d, err := time.ParseDuration(*r.Age); err == nil {
				effect += " age " + shortDuration(d)
			}
		}
		if r.Approval != nil {
			effect += " approval"
			if r.Approval.Group != nil {
				effect += " (" + *r.Approval.Group + ")"
			}
		}
		stages := make([]string, 0, len(r.Stages))
		for _, s := range r.Stages {
			stages = append(stages, string(s))
		}
		when := r.When
		if when == "" {
			when = "(always)"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Id, effect, r.Mode, strings.Join(stages, ","), when)
	}
	_ = tw.Flush()
	return b.String()
}

// shortDuration writes whole days as "3d", and anything else as Go does.
func shortDuration(d time.Duration) string {
	const day = 24 * time.Hour
	if d > 0 && d%day == 0 {
		return fmt.Sprintf("%dd", d/day)
	}
	return d.String()
}

func newPolicyList(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the policies in force",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.ListPoliciesWithResponse(cmd.Context())
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			if len(resp.JSON200.Policies) == 0 {
				return writeOut(env.Stdout, "no policies are in force: nothing is refused by policy\n")
			}
			var b bytes.Buffer
			tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tREVISION\tRULES\tFAIL MODE\tAPPLIED BY\tAPPLIED")
			for _, p := range resp.JSON200.Policies {
				_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\t%s\n", p.Name, p.Revision, len(p.Rules), p.FailMode, p.AppliedBy, p.AppliedAt.UTC().Format(time.RFC3339))
			}
			_ = tw.Flush()
			return writeOut(env.Stdout, b.String())
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func newPolicyGet(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Print a policy's source as applied",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetPolicyWithResponse(cmd.Context(), args[0])
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, resp.JSON200.Source)
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func newPolicyDelete(env Env) *cobra.Command {
	var sf serverFlags
	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Take a policy out of force",
		Long:  "delete takes a policy out of force, audited as you; its history is kept. Edges stop enforcing it within 60 s.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.DeletePolicyWithResponse(cmd.Context(), args[0])
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusNoContent {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			return writeOut(env.Stdout, fmt.Sprintf("policy %s deleted\n", args[0]))
		},
	}
	sf.register(cmd)
	return cmd
}

func newPolicyDiff(env Env) *cobra.Command {
	var (
		sf   serverFlags
		name string
	)
	cmd := &cobra.Command{
		Use:   "diff <file>",
		Short: "Show how a file differs from the policy in force",
		Long: "diff compares a policy file with the source in force under the same name, line by line.\n" +
			"To see which package versions a change would refuse, use airlockctl policy dry-run.",
		Example: "  airlockctl policy diff deploy/examples/policy/starter.yaml",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			src, name, err := readPolicy(args[0], name)
			if err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetPolicyWithResponse(cmd.Context(), name)
			if err != nil {
				return callError(c.server, err)
			}
			var applied string
			switch {
			case resp.StatusCode() == http.StatusOK && resp.JSON200 != nil:
				applied = resp.JSON200.Source
			case resp.StatusCode() == http.StatusNotFound:
				// Not in force: everything is new.
			default:
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if applied == src {
				return writeOut(env.Stdout, fmt.Sprintf("policy %s: no changes\n", name))
			}
			return writeOut(env.Stdout, fmt.Sprintf("--- policy %s in force\n+++ %s\n%s", name, args[0], lineDiff(applied, src)))
		},
	}
	sf.register(cmd)
	cmd.Flags().StringVar(&name, "name", "", "compare with this policy instead of the file's metadata.name")
	return cmd
}

// lineDiff writes the lines of a and b with "-" for lines only in a, "+"
// for lines only in b and " " for lines in both, from a longest common
// subsequence. Policy files are small, so quadratic is fine.
func lineDiff(a, b string) string {
	x, y := splitLines(a), splitLines(b)
	lcs := make([][]int, len(x)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			out.WriteString("  " + x[i] + "\n")
			i, j = i+1, j+1
		case i < len(x) && (j == len(y) || lcs[i+1][j] >= lcs[i][j+1]):
			out.WriteString("- " + x[i] + "\n")
			i++
		default:
			out.WriteString("+ " + y[j] + "\n")
			j++
		}
	}
	return out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}
