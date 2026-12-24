package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/michaelwinser/airlock/internal/ctl/clientcfg"
)

// Build endpoints on the edge (ADR-0016, docs/ci.md).
const (
	edgeBuildPath    = "/airlock/v1/build"
	edgeDeclaredPath = "/airlock/v1/build/declared"
	maxDeclaredFile  = 10 << 20
)

type ciBuildFlags struct {
	targetFlags
	commit, branch, pipelineURL string
}

func (f *ciBuildFlags) register(cmd *cobra.Command) {
	f.targetFlags.register(cmd)
	fl := cmd.Flags()
	fl.StringVar(&f.commit, "commit", "", "the commit built (default $GITHUB_SHA)")
	fl.StringVar(&f.branch, "branch", "", "the branch built (default $GITHUB_REF_NAME)")
	fl.StringVar(&f.pipelineURL, "pipeline-url", "", "the CI run's page (default the Actions run's URL)")
}

func newCIBegin(env Env) *cobra.Command {
	var f ciBuildFlags
	cmd := &cobra.Command{
		Use:   "begin",
		Short: "Tell Airlock a build started: its commit, branch and pipeline",
		Long: `Send the build's metadata to the edge, with the same identity its
package fetches use. In Forgejo or GitHub Actions the commit, branch and
run URL come from the run; elsewhere pass them. airlockctl build show
prints them.`,
		Example: "  airlockctl ci begin --url https://airlock.example --project payments-api --build 1234 --commit $SHA --branch main",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCIBuild(cmd.Context(), env, &f, nil, false)
		},
	}
	f.register(cmd)
	return cmd
}

func newCIEnd(env Env) *cobra.Command {
	var f ciBuildFlags
	cmd := &cobra.Command{
		Use:   "end [lockfile or SBOM...]",
		Short: "Tell Airlock a build finished, declaring its lockfiles or SBOMs",
		Long: `Upload each lockfile or SBOM the build declares (package-lock.json,
pnpm-lock.yaml, yarn.lock, go.sum, Cargo.lock, poetry.lock, uv.lock,
requirements.txt with exact pins, Gemfile.lock, or a CycloneDX or SPDX
SBOM) and record that the build finished. Airlock reconciles the declared
versions against what the build fetched: airlockctl build show.`,
		Example: "  airlockctl ci end package-lock.json go.sum",
		RunE: func(cmd *cobra.Command, files []string) error {
			return runCIBuild(cmd.Context(), env, &f, files, true)
		},
	}
	f.register(cmd)
	return cmd
}

func runCIBuild(ctx context.Context, env Env, f *ciBuildFlags, files []string, end bool) error {
	t, err := f.resolve(env, true)
	if err != nil {
		return err
	}
	if t.Identity.Build == "" {
		return usagef("no build: pass --build or set AIRLOCK_BUILD (in Actions, the run is the default)")
	}
	c, err := newEdgeClient(t)
	if err != nil {
		return err
	}
	for _, file := range files {
		if err := c.declare(ctx, env, file); err != nil {
			return err
		}
	}
	now := env.now().UTC()
	meta := map[string]any{}
	if end {
		meta["finished_at"] = now
	} else {
		meta["started_at"] = now
		for k, v := range map[string]string{
			"commit": pickEnv(env, f.commit, "GITHUB_SHA"), "branch": pickEnv(env, f.branch, "GITHUB_REF_NAME"),
			"pipeline_url": f.runURL(env),
		} {
			if v != "" {
				meta[k] = v
			}
		}
	}
	body, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("encode metadata: %w", err)
	}
	if _, err := c.put(ctx, edgeBuildPath, body); err != nil {
		return err
	}
	verb := "started"
	if end {
		verb = "finished"
	}
	_, _ = fmt.Fprintf(env.Stderr, "airlockctl: told %s that %s %s\n", t.URL, t.Identity, verb)
	return nil
}

func (f *ciBuildFlags) runURL(env Env) string {
	if f.pipelineURL != "" {
		return f.pipelineURL
	}
	server, repo, run := env.get("GITHUB_SERVER_URL"), env.get("GITHUB_REPOSITORY"), env.get("GITHUB_RUN_ID")
	if server == "" || repo == "" || run == "" {
		return ""
	}
	return strings.TrimSuffix(server, "/") + "/" + repo + "/actions/runs/" + run
}

func pickEnv(env Env, flag, name string) string {
	if flag != "" {
		return flag
	}
	return env.get(name)
}

// edgeClient sends build endpoints' requests with the identity as the
// bearer token, like npm does.
type edgeClient struct {
	base, identity string
	hc             *http.Client
}

func newEdgeClient(t clientcfg.Target) (*edgeClient, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if t.CAFile != "" {
		pool, err := certPool(t.CAFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.RootCAs = pool
	}
	return &edgeClient{
		base: strings.TrimSuffix(t.URL.String(), "/"), identity: t.Identity.String(),
		hc: &http.Client{Timeout: requestTimeout, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsCfg}},
	}, nil
}

func (c *edgeClient) declare(ctx context.Context, env Env, file string) error {
	path := file
	if !filepath.IsAbs(path) {
		wd, err := env.Getwd()
		if err != nil {
			return err
		}
		path = filepath.Join(wd, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("declare %s: %w", file, err)
	}
	if info.Size() > maxDeclaredFile {
		return fmt.Errorf("declare %s: %d bytes, more than the 10 MiB Airlock reads", file, info.Size())
	}
	body, err := os.ReadFile(path) //nolint:gosec // G304: the user names the files to declare.
	if err != nil {
		return fmt.Errorf("declare %s: %w", file, err)
	}
	resp, err := c.put(ctx, edgeDeclaredPath+"?file="+url.QueryEscape(filepath.Base(path)), body)
	if err != nil {
		return fmt.Errorf("declare %s: %w", file, err)
	}
	var r struct {
		Ecosystem           string
		Components, Skipped int
	}
	_ = json.Unmarshal(resp, &r) // Only for the message.
	skipped := ""
	if r.Skipped > 0 {
		skipped = fmt.Sprintf(" (%d entries without an exact version or of other ecosystems skipped)", r.Skipped)
	}
	noun := "components"
	if r.Components == 1 {
		noun = "component"
	}
	_, _ = fmt.Fprintf(env.Stderr, "airlockctl: declared %s: %d %s %s%s\n", file, r.Components, r.Ecosystem, noun, skipped)
	return nil
}

func (c *edgeClient) put(ctx context.Context, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.identity)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach the Airlock edge at %s: %w", c.base, err)
	}
	defer func() { _ = resp.Body.Close() }() // Read-only.
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read the edge's answer: %w", err)
	}
	if resp.StatusCode != http.StatusAccepted {
		var e struct{ Error string }
		if json.Unmarshal(out, &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("%s", e.Error) //nolint:err113 // The edge's message, verbatim.
		}
		return nil, fmt.Errorf("the edge answered %s: %s", resp.Status, bytes.TrimSpace(out)) //nolint:err113 // Verbatim.
	}
	return out, nil
}
