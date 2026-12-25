package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	gen "github.com/michaelwinser/airlock/api"
)

// exportPoll is how often --wait asks whether an export is done.
const exportPoll = time.Second

func newExport(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export datasets as CSV or JSON lines, and download them",
		Long: "An export writes a dataset to the control plane's storage (storage.url) in the background:\n" +
			"  usage      one row per project and version it used (first and last seen, builds)\n" +
			"  events     one row per fetch still in the hot ledger (no source IPs or user agents)\n" +
			"  decisions  one row per decided version: state, monitor state, the rules that matched\n" +
			"  findings   one row per finding, any source, open or resolved (VEX not applied)\n" +
			"With --project, decisions and findings cover the versions the project used.\n" +
			"Once it is done, airlockctl export show gives short-lived download links, and --download\n" +
			"fetches the files and checks their SHA-256.",
	}
	cmd.AddCommand(newExportCreate(env), newExportShow(env), newExportList(env))
	return cmd
}

// exportFlags are the flags that wait for and download an export.
type exportFlags struct {
	wait     bool
	download string
}

func (f *exportFlags) register(cmd *cobra.Command, wait bool) {
	if wait {
		cmd.Flags().BoolVar(&f.wait, "wait", false, "wait until the export is done (implied by --download)")
	}
	cmd.Flags().StringVar(&f.download, "download", "", "download the export's files into this directory")
}

func newExportCreate(env Env) *cobra.Command {
	var (
		sf                                   serverFlags
		ef                                   exportFlags
		output, format, project, since, till string
	)
	cmd := &cobra.Command{
		Use:   "create <usage|events|decisions|findings>",
		Short: "Start an export",
		Example: "  airlockctl export create usage --download .\n" +
			"  airlockctl export create events --project team-a/payments-api --since 2026-12-01 --format jsonl --wait",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			body, err := exportBody(args[0], format, project, since, till)
			if err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.CreateExportWithResponse(cmd.Context(), body)
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusAccepted || resp.JSON202 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if !ef.wait && ef.download == "" {
				if output == "json" {
					return writeOut(env.Stdout, string(resp.Body))
				}
				return writeOut(env.Stdout, fmt.Sprintf("%s: %s export queued; see airlockctl export show %[1]s\n", resp.JSON202.Id, resp.JSON202.Dataset))
			}
			return finishExport(cmd.Context(), env, c, resp.JSON202.Id, ef, output)
		},
	}
	cmd.Flags().StringVar(&format, "format", "", "csv (the default) or jsonl")
	cmd.Flags().StringVar(&project, "project", "", "only this project's rows, by path or prj_ ID")
	cmd.Flags().StringVar(&since, "since", "", "events: fetches at or after this date (UTC) or RFC 3339 time")
	cmd.Flags().StringVar(&till, "until", "", "events: fetches before this date (UTC) or RFC 3339 time")
	ef.register(cmd, true)
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func exportBody(dataset, format, project, since, till string) (gen.ExportCreate, error) {
	body := gen.ExportCreate{Dataset: gen.ExportCreateDataset(dataset), Project: optional(project)}
	if format != "" {
		f := gen.ExportCreateFormat(format)
		body.Format = &f
	}
	var err error
	if body.Since, err = exportTime("--since", since); err != nil {
		return body, err
	}
	body.Until, err = exportTime("--until", till)
	return body, err
}

func exportTime(flag, s string) (*time.Time, error) {
	if s == "" {
		return nil, nil //nolint:nilnil // No bound.
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return &t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return &t, nil
	}
	return nil, usagef("%s %q: want a date such as 2026-12-01 or an RFC 3339 time", flag, s)
}

func newExportShow(env Env) *cobra.Command {
	var (
		sf     serverFlags
		ef     exportFlags
		output string
	)
	cmd := &cobra.Command{
		Use:     "show <exp_id>",
		Short:   "Show an export and fresh download links, or download its files",
		Example: "  airlockctl export show exp_01J… --download ./exports",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			return finishExport(cmd.Context(), env, c, args[0], ef, output)
		},
	}
	ef.register(cmd, false)
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

// finishExport shows an export, waiting for it and downloading its files
// as ef asks.
func finishExport(ctx context.Context, env Env, c *apiClient, exportID string, ef exportFlags, output string) error {
	e, body, err := getExport(ctx, c, exportID, ef.wait || ef.download != "")
	if err != nil {
		return err
	}
	if e.State == gen.ExportStateFailed {
		return fmt.Errorf("export %s failed: %s", e.Id, deref(e.Error))
	}
	if ef.download != "" {
		if err := downloadExport(ctx, env, c, e, ef.download); err != nil {
			return err
		}
	}
	if output == "json" {
		return writeOut(env.Stdout, string(body))
	}
	return writeOut(env.Stdout, describeExport(*e, ef.download == ""))
}

// getExport reads an export, and with wait reads it again until it is
// done or failed.
func getExport(ctx context.Context, c *apiClient, exportID string, wait bool) (*gen.Export, []byte, error) {
	for {
		resp, err := c.GetExportWithResponse(ctx, exportID)
		if err != nil {
			return nil, nil, callError(c.server, err)
		}
		if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
			return nil, nil, apiError(c.server, resp.StatusCode(), resp.Body)
		}
		e := resp.JSON200
		if !wait || (e.State != gen.ExportStateQueued && e.State != gen.ExportStateRunning) {
			return e, resp.Body, nil
		}
		select {
		case <-ctx.Done():
			return nil, nil, fmt.Errorf("waiting for export %s: %w", exportID, ctx.Err())
		case <-time.After(exportPoll):
		}
	}
}

func describeExport(e gen.Export, links bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s export (%s) %s, asked by %s at %s\n", e.Id, e.Dataset, e.Format, e.State, e.By, e.CreatedAt.UTC().Format(time.RFC3339))
	if e.Project != nil {
		fmt.Fprintf(&b, "  project %s\n", *e.Project)
	}
	for _, f := range e.Files {
		fmt.Fprintf(&b, "  %s: %d rows, %d bytes, sha256 %s\n", f.Name, f.Rows, f.Bytes, f.Sha256)
		if links {
			fmt.Fprintf(&b, "    %s (until %s)\n", f.Url, f.ExpiresAt.UTC().Format(time.RFC3339))
		}
	}
	return b.String()
}

// downloadExport fetches each file into dir and checks its SHA-256. The
// links are their own credential: no token is sent.
func downloadExport(ctx context.Context, env Env, c *apiClient, e *gen.Export, dir string) error {
	base, err := url.Parse(c.server)
	if err != nil {
		return fmt.Errorf("server URL: %w", err)
	}
	hc := &http.Client{Transport: c.transport}
	for _, f := range e.Files {
		ref, err := url.Parse(f.Url)
		if err != nil || filepath.Base(f.Name) != f.Name {
			return fmt.Errorf("export %s: the control plane sent a bad file %q", e.Id, f.Name)
		}
		path := filepath.Join(dir, f.Name)
		if err := fetchTo(ctx, hc, base.ResolveReference(ref).String(), path, f.Sha256); err != nil {
			return fmt.Errorf("download %s: %w", f.Name, err)
		}
		if err := writeOut(env.Stderr, fmt.Sprintf("downloaded %s (%d rows, sha256 checked)\n", path, f.Rows)); err != nil {
			return err
		}
	}
	return nil
}

func fetchTo(ctx context.Context, hc *http.Client, link, path, sum string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return fmt.Errorf("link: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512)) // Best effort: the reason, if any.
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	tmp := path + ".part"
	out, err := os.Create(tmp) //nolint:gosec // G304: the user names the directory.
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), resp.Body)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != sum {
		err = fmt.Errorf("its SHA-256 is not %s: try again", sum)
	}
	if err != nil {
		_ = os.Remove(tmp) // Best effort.
		return fmt.Errorf("write: %w", err)
	}
	return os.Rename(tmp, path) //nolint:wrapcheck // Names both paths.
}

func newExportList(env Env) *cobra.Command {
	var (
		sf     serverFlags
		output string
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the newest exports",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkOutput(output); err != nil {
				return err
			}
			c, err := sf.client(env)
			if err != nil {
				return err
			}
			resp, err := c.ListExportsWithResponse(cmd.Context())
			if err != nil {
				return callError(c.server, err)
			}
			if resp.StatusCode() != http.StatusOK || resp.JSON200 == nil {
				return apiError(c.server, resp.StatusCode(), resp.Body)
			}
			if output == "json" {
				return writeOut(env.Stdout, string(resp.Body))
			}
			var b strings.Builder
			tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "ID\tDATASET\tFORMAT\tPROJECT\tSTATE\tCREATED\tBY")
			for _, e := range resp.JSON200.Items {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Id, e.Dataset, e.Format, dash(deref(e.Project)), e.State, e.CreatedAt.UTC().Format(time.RFC3339), e.By)
			}
			_ = tw.Flush() // Writes to a strings.Builder never fail.
			return writeOut(env.Stdout, b.String())
		},
	}
	sf.register(cmd)
	outputFlag(cmd, &output)
	return cmd
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
