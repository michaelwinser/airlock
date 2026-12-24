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

func newVEX(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vex",
		Short: "Add, list and revoke VEX statements",
		Long: "A VEX statement says whether a vulnerability affects some versions of a package: not_affected,\n" +
			"affected, fixed or under_investigation. It names the vulnerability by any of its IDs and covers its\n" +
			"findings whichever source reported them; the newest statement that covers a version is in force.\n" +
			"airlockctl vulns leaves out not_affected findings unless --not-affected. Policy rules see the\n" +
			"status as an advisory's vex, and nothing is relaxed unless a rule tests it, such as\n" +
			"advisories.exists(a, a.severity == \"critical\" && a.vex != \"not_affected\").\n" +
			"Reports sent with airlockctl findings ingest (CycloneDX analysis) make statements too.",
	}
	cmd.AddCommand(newVEXAdd(env), newVEXList(env), newVEXRevoke(env))
	return cmd
}

func newVEXAdd(env Env) *cobra.Command {
	var (
		sf                                      serverFlags
		output, as, status, versions, why, note string
	)
	cmd := &cobra.Command{
		Use:   "add <advisory> <purl[@version]>",
		Short: "State whether a vulnerability affects a version, a range of versions, or every version",
		Example: "  airlockctl vex add CVE-2021-23337 pkg:npm/lodash@4.17.20 --status not_affected \\\n" +
			"      --justification vulnerable_code_not_in_execute_path --detail \"we never call template()\"\n" +
			"  airlockctl vex add GHSA-xxxx pkg:pypi/requests --versions 'vers:pypi/<2.32.0' --status under_investigation",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			name, err := env.as(as)
			if err != nil {
				return err
			}
			if status == "" {
				return usagef("vex add needs --status: not_affected, affected, fixed or under_investigation")
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			body := gen.VEXCreate{
				Advisory: args[0], Purl: args[1], Status: gen.VEXCreateStatus(status), By: name,
				Versions: optional(versions), Justification: optional(why), Detail: optional(note),
			}
			resp, err := c.AddVEXWithResponse(cmd.Context(), body)
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusCreated || resp.JSON201 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			v := resp.JSON201
			return writeOut(env.Stdout, fmt.Sprintf("%s: %s is %s in %s\n", v.Id, v.Advisory, v.Status, covers(*v)))
		},
	}
	asFlag(cmd, &as)
	cmd.Flags().StringVar(&status, "status", "", "not_affected, affected, fixed or under_investigation (required)")
	cmd.Flags().StringVar(&versions, "versions", "", "a vers range instead of one version, such as 'vers:npm/>=1.0.0|<2.0.0'")
	cmd.Flags().StringVar(&why, "justification", "", "why, as VEX names it, such as vulnerable_code_not_in_execute_path")
	cmd.Flags().StringVar(&note, "detail", "", "why, in words (not_affected needs this or --justification)")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func covers(v gen.VEXStatement) string {
	switch {
	case v.Versions == "":
		return v.Purl + " (every version)"
	case strings.HasPrefix(v.Versions, "vers:"):
		return v.Purl + " " + v.Versions
	default:
		return v.Purl + "@" + v.Versions
	}
}

func newVEXList(env Env) *cobra.Command {
	var (
		sf          serverFlags
		output, pkg string
		all         bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List VEX statements in force (--all for revoked and replaced ones too)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.ListVEXWithResponse(cmd.Context(), &gen.ListVEXParams{All: &all, Package: optional(pkg)})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, vexText(resp.JSON200.Items))
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include revoked and replaced statements")
	cmd.Flags().StringVar(&pkg, "package", "", "only this package's (versionless package URL)")
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func vexText(vs []gen.VEXStatement) string {
	if len(vs) == 0 {
		return "no VEX statements\n"
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tADVISORY\tCOVERS\tSTATUS\tSTATE\tBY\tSINCE\tWHY")
	for _, v := range vs {
		why := strings.TrimSpace(strings.Join([]string{v.Justification, v.Detail}, " "))
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", v.Id, v.Advisory, covers(v), v.Status, v.State, v.Author,
			v.CreatedAt.UTC().Format(time.RFC3339), why)
	}
	_ = tw.Flush()
	return b.String()
}

func newVEXRevoke(env Env) *cobra.Command {
	var sf serverFlags
	var output, as string
	cmd := &cobra.Command{
		Use:   "revoke <vex-id>",
		Short: "Take a VEX statement out of force",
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
			resp, err := c.RevokeVEXWithResponse(cmd.Context(), args[0], gen.VEXRevoke{By: name})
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
