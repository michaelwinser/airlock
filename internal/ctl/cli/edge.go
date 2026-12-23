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

func newEdge(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "edge",
		Short: "Add edges and issue their tokens",
		Long: "edge manages the data-plane nodes that ship usage events to the control plane.\n" +
			"Each edge authenticates with a token: add the edge, then issue it one.",
		Example: "  airlockctl edge create edge-us-1\n" +
			"  airlockctl edge token edge-us-1 --out /run/secrets/airlock-edge-token",
	}
	cmd.AddCommand(newEdgeCreate(env), newEdgeList(env), newEdgeToken(env))
	return cmd
}

func newEdgeCreate(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Add an edge",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.CreateEdgeWithResponse(cmd.Context(), gen.CreateEdgeJSONRequestBody{Name: args[0]})
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusCreated || resp.JSON201 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			e := resp.JSON201
			return writeOut(env.Stdout, fmt.Sprintf("Edge     %s\nID       %s\nCreated  %s\nNext: airlockctl edge token %s\n",
				e.Name, e.Id, e.CreatedAt.UTC().Format(time.RFC3339), e.Name))
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func newEdgeList(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		cursor string
		limit  int
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List edges, one page at a time",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			params := &gen.ListEdgesParams{Limit: &limit}
			if cursor != "" {
				params.Cursor = &cursor
			}
			resp, err := c.ListEdgesWithResponse(cmd.Context(), params)
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeEdgeTable(env, *resp.JSON200)
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	cmd.Flags().IntVar(&limit, "limit", 100, "the most edges to show (1 to 500)")
	cmd.Flags().StringVar(&cursor, "cursor", "", "continue from a previous page's cursor")
	return cmd
}

func writeEdgeTable(env Env, list gen.EdgeList) error {
	if len(list.Items) == 0 && list.NextCursor == nil {
		return writeOut(env.Stdout, "No edges. Add one: airlockctl edge create <name>\n")
	}
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "EDGE\tID\tCREATED\tLAST SEEN") // A bytes.Buffer never fails.
	for _, e := range list.Items {
		seen := "never"
		if e.LastUsedAt != nil {
			seen = e.LastUsedAt.UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Name, e.Id, e.CreatedAt.UTC().Format(time.RFC3339), seen)
	}
	_ = tw.Flush()
	if list.NextCursor != nil {
		_, _ = fmt.Fprintf(&b, "More: airlockctl edge list --cursor %s\n", *list.NextCursor)
	}
	return writeOut(env.Stdout, b.String())
}

func newEdgeToken(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
		out    string
	)
	cmd := &cobra.Command{
		Use:   "token <name>",
		Short: "Issue a new token for an edge",
		Long: "token issues a new token for the edge and prints it, or writes it to --out (mode 0600).\n" +
			"The token is shown once: the control plane keeps only a hash. Earlier tokens stay valid,\n" +
			"so an edge can move to the new one without downtime.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			if out != "" && output == "json" {
				return usagef("--out writes only the token: drop -o json")
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.IssueEdgeTokenWithResponse(cmd.Context(), args[0])
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusCreated || resp.JSON201 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			t := resp.JSON201
			switch {
			case output == "json":
				return writeOut(env.Stdout, string(resp.Body))
			case out != "":
				if err := writePrivate(out, t.Token+"\n"); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(env.Stderr, "airlockctl: wrote token %s for edge %s to %s\n", t.Id, t.Edge, out)
				return nil
			default:
				_, _ = fmt.Fprintf(env.Stderr, "airlockctl: token %s for edge %s; store it now, it is not shown again\n", t.Id, t.Edge)
				return writeOut(env.Stdout, t.Token+"\n")
			}
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	cmd.Flags().StringVar(&out, "out", "", "write the token to this file (mode 0600) instead of printing it")
	return cmd
}
