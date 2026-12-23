package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/michaelwinser/airlock/internal/ctl/clientcfg"
)

func newSetup(env Env) *cobra.Command {
	var (
		tf     targetFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "setup <ecosystem>... | all",
		Short: "Print the configuration that routes a package manager through Airlock",
		Long: `Print the configuration that routes a package manager through Airlock,
naming a project and optionally a build, for a person to add to a project
or a workstation. Ecosystems: npm, pypi, go, cargo, gem, or all.

In CI, use "airlockctl ci env" instead: it applies the same settings
without editing the repository.`,
		Example: "  airlockctl setup npm --url https://airlock.example --project payments-api",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ecos, err := ecosystems(args)
			if err != nil {
				return err
			}
			t, err := tf.resolve(env, false)
			if err != nil {
				return err
			}
			var all []clientcfg.Instructions
			for _, e := range ecos {
				all = append(all, clientcfg.Setup(t, e))
			}
			switch output {
			case "text":
				return writeSetupText(env.Stdout, t, all)
			case "json":
				return writeJSON(env.Stdout, all)
			default:
				return usagef("--output %q: use text or json", output)
			}
		},
	}
	tf.register(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text or json")
	return cmd
}

func ecosystems(args []string) ([]clientcfg.Ecosystem, error) {
	var out []clientcfg.Ecosystem
	seen := map[clientcfg.Ecosystem]bool{}
	for _, a := range args {
		for _, name := range strings.Split(a, ",") {
			if strings.TrimSpace(name) == "all" {
				return clientcfg.All, nil
			}
			e, err := clientcfg.ParseEcosystem(name)
			if err != nil {
				return nil, usageError{err}
			}
			if !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	return out, nil
}

func writeSetupText(w io.Writer, t clientcfg.Target, all []clientcfg.Instructions) error {
	who := "naming no project (anonymous)"
	if t.Identity.Project != "" {
		who = "as " + t.Identity.String()
	}
	var b strings.Builder
	for i, in := range all {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "# %s: fetch through %s %s\n", in.Ecosystem, t.URL, who)
		for _, s := range in.Snippets {
			fmt.Fprintf(&b, "\n# In %s:\n%s", s.Where, s.Content)
		}
		for _, n := range in.Notes {
			fmt.Fprintf(&b, "\n# Note: %s", n)
		}
		if len(in.Notes) > 0 {
			b.WriteString("\n")
		}
	}
	return writeOut(w, b.String())
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func writeOut(w io.Writer, s string) error {
	if _, err := io.WriteString(w, s); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}
