package cli

import (
	"net/http"

	"github.com/spf13/cobra"
)

func newDTrack(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dtrack",
		Short: "Dependency-Track: read its findings now",
		Long: "When dtrack.url is set, each build that says it finished (airlockctl ci end) has its SBOM uploaded to\n" +
			"the Dependency-Track project of the same name, as the version its branch names (main if none), and\n" +
			"Dependency-Track's findings and analyses are read back every dtrack.pull_every as findings of source\n" +
			"dtrack (airlockctl vulns --source dtrack) and VEX statements (airlockctl vex list).",
	}
	var sf serverFlags
	sync := &cobra.Command{
		Use:   "sync",
		Short: "Read Dependency-Track's findings now, without waiting for the next pull",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.SyncDTrackWithResponse(cmd.Context())
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusAccepted {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			return writeOut(env.Stdout, "queued: findings are read from Dependency-Track in the background (airlockctl vulns --source dtrack)\n")
		},
	}
	sf.register(sync)
	cmd.AddCommand(sync)
	return cmd
}
