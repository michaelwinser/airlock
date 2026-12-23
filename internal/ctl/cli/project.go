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

func newProject(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "project",
		Short: "Register and list projects",
		Long: "project manages the projects that builds name (docs/ci.md). A project appears once a\n" +
			"build names it; registering it is optional until the control plane requires it.",
	}
	cmd.AddCommand(newProjectCreate(env), newProjectList(env), newProjectShow(env))
	return cmd
}

// outputFlag registers -o text|json.
func outputFlag(cmd *cobra.Command, output *string) {
	cmd.Flags().StringVarP(output, "output", "o", "text", "output format: text or json (the API's JSON)")
}

func checkOutput(output string) error {
	if output != "text" && output != "json" {
		return usagef("--output %q: use text or json", output)
	}
	return nil
}

func newProjectCreate(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:     "create <path>",
		Short:   "Register a project",
		Example: "  airlockctl project create team-a/payments-api",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.CreateProjectWithResponse(cmd.Context(), gen.CreateProjectJSONRequestBody{Path: args[0]})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusCreated || resp.JSON201 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			return printProject(env, output, resp.Body, *resp.JSON201)
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func newProjectShow(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "show <path|id>",
		Short: "Show a project",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetProjectWithResponse(cmd.Context(), args[0])
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			return printProject(env, output, resp.Body, *resp.JSON200)
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func printProject(env Env, output string, body []byte, p gen.Project) error {
	if output == "json" {
		return writeOut(env.Stdout, string(body)) // The API's JSON, unmodified (CODE-CLI-2).
	}
	return writeOut(env.Stdout, fmt.Sprintf("Project     %s\nID          %s\nCreated     %s\nRegistered  %s\n",
		p.Path, p.Id, p.CreatedAt.UTC().Format(time.RFC3339), registered(p, "no: only named by builds")))
}

func registered(p gen.Project, no string) string {
	if p.RegisteredAt == nil {
		return no
	}
	return p.RegisteredAt.UTC().Format(time.RFC3339)
}

func newProjectList(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		cursor string
		limit  int
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List projects, one page at a time",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			params := &gen.ListProjectsParams{Limit: &limit}
			if cursor != "" {
				params.Cursor = &cursor
			}
			resp, err := c.ListProjectsWithResponse(cmd.Context(), params)
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeProjectTable(env, *resp.JSON200)
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	cmd.Flags().IntVar(&limit, "limit", 100, "the most projects to show (1 to 500)")
	cmd.Flags().StringVar(&cursor, "cursor", "", "continue from a previous page's cursor")
	return cmd
}

func writeProjectTable(env Env, list gen.ProjectList) error {
	if len(list.Items) == 0 && list.NextCursor == nil {
		return writeOut(env.Stdout, "No projects.\n")
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PROJECT\tID\tCREATED\tREGISTERED") // A bytes.Buffer never fails.
	for _, p := range list.Items {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Path, p.Id, p.CreatedAt.UTC().Format(time.RFC3339), registered(p, "no"))
	}
	_ = tw.Flush()
	if list.NextCursor != nil {
		_, _ = fmt.Fprintf(&b, "More: airlockctl project list --cursor %s\n", *list.NextCursor)
	}
	return writeOut(env.Stdout, b.String())
}
