package cli

import (
	"fmt"
	"net/http"
	"os"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

func newSBOM(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sbom",
		Short: "Export SBOMs of what builds and projects fetched",
		Long: "sbom exports a CycloneDX 1.6 or SPDX 2.3 JSON SBOM of the package versions a build or project\n" +
			"fetched through Airlock, each annotated with its policy decision (airlock:decision) and when it\n" +
			"was first fetched (airlock:fetched-at).",
	}
	cmd.AddCommand(newSBOMBuild(env), newSBOMProject(env))
	return cmd
}

// sbomFlags are the flags both subcommands take.
type sbomFlags struct {
	sf     serverFlags
	format string
	out    string
}

func (f *sbomFlags) register(cmd *cobra.Command) {
	f.sf.register(cmd)
	cmd.Flags().StringVar(&f.format, "format", "cyclonedx", "cyclonedx (CycloneDX 1.6 JSON) or spdx (SPDX 2.3 JSON)")
	cmd.Flags().StringVar(&f.out, "out", "", "write the SBOM to this file instead of standard output")
}

func (f *sbomFlags) check() error {
	if f.format != "cyclonedx" && f.format != "spdx" {
		return fmt.Errorf("--format must be cyclonedx or spdx, not %q", f.format)
	}
	return nil
}

// write sends a fetched SBOM to standard output or --out.
func (f *sbomFlags) write(env Env, server string, code int, body []byte) error {
	if code != http.StatusOK {
		return apiError(server, code, body)
	}
	if f.out == "" {
		return writeOut(env.Stdout, string(body))
	}
	if err := os.WriteFile(f.out, body, 0o644); err != nil { //nolint:gosec // An SBOM is not a secret.
		return fmt.Errorf("write %s: %w", f.out, err)
	}
	return writeOut(env.Stdout, fmt.Sprintf("wrote %s (%s, %d bytes)\n", f.out, f.format, len(body)))
}

func newSBOMBuild(env Env) *cobra.Command {
	var f sbomFlags
	cmd := &cobra.Command{
		Use:     "build <project~build|build-id>",
		Short:   "Export the SBOM of a build: every version it fetched",
		Example: "  airlockctl sbom build team-a/payments-api~build-0123 --format spdx --out build.spdx.json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := f.check(); err != nil {
				return err
			}
			c, err := f.sf.client(env)
			if err != nil {
				return err
			}
			format := gen.GetBuildSbomParamsFormat(f.format)
			resp, err := c.GetBuildSbomWithResponse(cmd.Context(), args[0], &gen.GetBuildSbomParams{Format: &format})
			if err != nil {
				return callError(c.server, err)
			}
			return f.write(env, c.server, resp.StatusCode(), resp.Body)
		},
	}
	f.register(cmd)
	return cmd
}

func newSBOMProject(env Env) *cobra.Command {
	var (
		f                    sbomFlags
		since, until, branch string
	)
	cmd := &cobra.Command{
		Use:     "project <project>",
		Short:   "Export the SBOM of a project: every version it fetched on some days (default the last 30), or its newest build on a branch",
		Example: "  airlockctl sbom project team-a/payments-api --since 2026-12-01\n  airlockctl sbom project team-a/payments-api --branch main",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := f.check(); err != nil {
				return err
			}
			format := gen.GetProjectSbomParamsFormat(f.format)
			params := gen.GetProjectSbomParams{Format: &format}
			if branch != "" {
				params.Branch = &branch
			}
			for _, d := range []struct {
				flag, v string
				to      **openapi_types.Date
			}{{"--since", since, &params.Since}, {"--until", until, &params.Until}} {
				if d.v == "" {
					continue
				}
				t, err := time.Parse(time.DateOnly, d.v)
				if err != nil {
					return fmt.Errorf("%s must be a date, YYYY-MM-DD: %q", d.flag, d.v)
				}
				*d.to = &openapi_types.Date{Time: t}
			}
			c, err := f.sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetProjectSbomWithResponse(cmd.Context(), args[0], &params)
			if err != nil {
				return callError(c.server, err)
			}
			return f.write(env, c.server, resp.StatusCode(), resp.Body)
		},
	}
	f.register(cmd)
	cmd.Flags().StringVar(&since, "since", "", "the first day, YYYY-MM-DD (default 30 days before --until)")
	cmd.Flags().StringVar(&until, "until", "", "the last day, YYYY-MM-DD (default today)")
	cmd.Flags().StringVar(&branch, "branch", "", "instead of days, the newest build on this branch (as airlockctl ci begin reported it)")
	cmd.MarkFlagsMutuallyExclusive("branch", "since")
	cmd.MarkFlagsMutuallyExclusive("branch", "until")
	return cmd
}
