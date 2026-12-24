package cli

import (
	"net/http"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

func newAnomaly(env Env) *cobra.Command {
	cmd := &cobra.Command{Use: "anomaly", Short: "List anomalies flagged in usage"}
	var (
		l       listFlags
		project string
	)
	list := &cobra.Command{
		Use:   "list",
		Short: "List anomalies, newest first",
		Long: "list shows anomalies: projects seen from a network (a /24, or /64 for IPv6) they were not seen\n" +
			"from before. They are flags for people to look at; nothing is blocked.",
		Example: "  airlockctl anomaly list\n  airlockctl anomaly list --project team-a/payments-api",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(l.output); err != nil {
				return err
			}
			c, err := l.sf.client(env)
			if err != nil {
				return err
			}
			params := &gen.ListAnomaliesParams{Cursor: l.cursorParam(), Limit: &l.limit}
			if project != "" {
				params.Project = &project
			}
			resp, err := c.ListAnomaliesWithResponse(cmd.Context(), params)
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if l.output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			found := resp.JSON200
			if len(found.Items) == 0 && found.NextCursor == nil {
				return writeOut(env.Stdout, "No anomalies.\n")
			}
			rows := make([][]string, 0, len(found.Items))
			for _, a := range found.Items {
				rows = append(rows, []string{stamp(a.DetectedAt), string(a.Kind), a.Project.Path, a.Network, a.SourceIp, a.Identity})
			}
			command := "anomaly list"
			if project != "" {
				command += " --project " + project
			}
			return writeOut(env.Stdout, table("DETECTED\tKIND\tPROJECT\tNETWORK\tSOURCE IP\tIDENTITY", rows)+more(command, found.NextCursor))
		},
	}
	l.register(list, "anomalies")
	list.Flags().StringVar(&project, "project", "", "only this project's anomalies (path or prj_ ID)")
	cmd.AddCommand(list)
	return cmd
}
