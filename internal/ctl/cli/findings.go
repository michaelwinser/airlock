package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

func newFindings(env Env) *cobra.Command {
	cmd := &cobra.Command{Use: "findings", Short: "Send vulnerability findings from other tools"}
	var (
		sf             serverFlags
		source, format string
	)
	ingest := &cobra.Command{
		Use:   "ingest <report-file>",
		Short: "Send a scanner's vulnerability report",
		Long: "ingest sends a report to the control plane, which makes the findings of --source for the versions the\n" +
			"report names exactly the report's: new ones open, and ones it no longer lists resolve. Other sources'\n" +
			"findings are untouched, and findings of one vulnerability from several sources show as one\n" +
			"(airlockctl vulns, SOURCE). Policy sees them as it sees Airlock's own.\n\n" +
			"Formats:\n" +
			"  osv        osv-scanner --format json, or OSV records listing the versions they affect\n" +
			"  cyclonedx  a CycloneDX VDR or VEX (JSON); a vulnerability analyzed as not_affected or resolved\n" +
			"             is not a finding\n" +
			"  sarif      SARIF 2.1.0 whose results name a package URL (properties.purl, or a logical location)",
		Example: "  osv-scanner --format json -r . > osv.json\n  airlockctl findings ingest osv.json --source osv-scanner\n" +
			"  airlockctl findings ingest vdr.cdx.json --source trivy --format cyclonedx",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if source == "" {
				return usagef("--source is required: who made the report, such as trivy")
			}
			f := gen.IngestFindingsParamsFormat(format)
			if !f.Valid() {
				return usagef("--format %q: use osv, cyclonedx or sarif", format)
			}
			raw, err := os.ReadFile(args[0])
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return usagef("%s does not exist", args[0])
				}
				return fmt.Errorf("read report: %w", err)
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.IngestFindingsWithBodyWithResponse(cmd.Context(), &gen.IngestFindingsParams{Source: source, Format: f}, "application/octet-stream", bytes.NewReader(raw))
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			r := resp.JSON200
			return writeOut(env.Stdout, fmt.Sprintf("%s: %d versions, %d findings opened, %d resolved\n", r.Source, r.Versions, r.Opened, r.Resolved))
		},
	}
	sf.register(ingest)
	ingest.Flags().StringVar(&source, "source", "", "who made the report: lower-case letters, digits and hyphens, such as trivy (required)")
	ingest.Flags().StringVar(&format, "format", "osv", "the report's format: osv, cyclonedx or sarif")
	cmd.AddCommand(ingest)
	return cmd
}
