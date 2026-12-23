package cli

import (
	"fmt"
	"net/http"

	"github.com/spf13/cobra"
)

func newStatus(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the control plane's state",
		Long:  "status shows the control plane's version and the state of its database.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if output != "text" && output != "json" {
				return usagef("--output %q: use text or json", output)
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetStatusWithResponse(cmd.Context())
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if resp.JSON200 == nil {
				return errNoBody
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body)) // The API's JSON, unmodified (CODE-CLI-2).
			}
			st := resp.JSON200
			db := "ok"
			if !st.Database.Ok {
				db = "UNREACHABLE"
			}
			return writeOut(env.Stdout, fmt.Sprintf("Control plane  %s  (version %s)\nDatabase       %s, schema version %d\n",
				c.server, st.Version, db, st.Database.SchemaVersion))
		},
	}
	sf.register(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text or json")
	return cmd
}
