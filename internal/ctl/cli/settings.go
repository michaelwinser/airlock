package cli

import (
	"fmt"
	"net/http"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

// settingNames are the settings `settings set` takes, by name.
var settingNames = map[string]func(*gen.UpdateSettingsJSONRequestBody, bool){
	"require-registered-project": func(b *gen.UpdateSettingsJSONRequestBody, v bool) {
		b.Identity = &struct {
			RequireRegisteredProject *bool `json:"require_registered_project,omitempty"`
		}{RequireRegisteredProject: &v}
	},
}

func newSettings(env Env) *cobra.Command {
	cmd := &cobra.Command{Use: "settings", Short: "Show and change org-wide settings"}
	var (
		sf     serverFlags
		output string
	)
	show := &cobra.Command{
		Use:   "show",
		Short: "Show the settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.GetSettingsWithResponse(cmd.Context())
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			return writeOut(env.Stdout, settingsText(resp.JSON200))
		},
	}
	sf.register(show)
	outputFlag(show, &output)
	cmd.AddCommand(show, newSettingsSet(env))
	return cmd
}

func newSettingsSet(env Env) *cobra.Command {
	var sf serverFlags
	cmd := &cobra.Command{
		Use:   "set <name> on|off",
		Short: "Change a setting",
		Long: "set changes one setting, audited as you. Edges apply it within 60 s.\n\n" +
			"Settings:\n  require-registered-project  refuse identities whose project is not registered (catches typos)",
		Example: "  airlockctl settings set require-registered-project on",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			apply, ok := settingNames[args[0]]
			if !ok {
				return usagef("unknown setting %q: the settings are require-registered-project", args[0])
			}
			var v bool
			switch args[1] {
			case "on", "true":
				v = true
			case "off", "false":
			default:
				return usagef("%s takes on or off, not %q", args[0], args[1])
			}
			var body gen.UpdateSettingsJSONRequestBody
			apply(&body, v)
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.UpdateSettingsWithResponse(cmd.Context(), body)
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			return writeOut(env.Stdout, settingsText(resp.JSON200)+"Edges apply changes within 60 s.\n")
		},
	}
	sf.register(cmd)
	return cmd
}

func settingsText(s *gen.Settings) string {
	onOff := "off"
	if s.Identity.RequireRegisteredProject {
		onOff = "on"
	}
	changed := "never changed"
	if s.UpdatedAt != nil {
		changed = "last changed " + stamp(*s.UpdatedAt)
	}
	return fmt.Sprintf("require-registered-project  %s\n(%s)\n", onOff, changed)
}
