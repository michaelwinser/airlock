package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/michaelwinser/airlock/internal/ctl/clientcfg"
)

func newCI(env Env) *cobra.Command {
	ci := &cobra.Command{Use: "ci", Short: "Configure package clients in a CI job, and report its build"}
	ci.AddCommand(newCIEnv(env), newCIBegin(env), newCIEnd(env))
	return ci
}

type ciEnvFlags struct {
	targetFlags
	dir, cargoHome, output string
	ecosystems             []string
}

func newCIEnv(env Env) *cobra.Command {
	var f ciEnvFlags
	cmd := &cobra.Command{
		Use:   "env",
		Short: "Write client settings for a CI job and print them as environment variables",
		Long: `Write the settings that route npm, pip, Go, Cargo and Bundler through
Airlock, naming the project and build, and print the environment variables
that point the clients at them. The repository is not changed.

Files go in --dir. Cargo reads its source replacement only from config
files, so a marked block is merged into $CARGO_HOME/config.toml.

In Forgejo or GitHub Actions the project defaults to the repository
(lower-cased) and the build to run-$GITHUB_RUN_ID, so a job needs only:

  airlockctl ci env --url https://airlock.example >> "$GITHUB_ENV"

Elsewhere, apply the variables to the current shell with:

  eval "$(airlockctl ci env --output sh --project payments-api --build build-0123)"`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runCIEnv(env, &f) },
	}
	f.register(cmd)
	fl := cmd.Flags()
	fl.StringVar(&f.dir, "dir", "", "directory for the generated files (default $RUNNER_TEMP/airlock, else a temporary directory)")
	fl.StringVar(&f.cargoHome, "cargo-home", "", "Cargo's home directory (default $CARGO_HOME, else ~/.cargo)")
	fl.StringSliceVar(&f.ecosystems, "ecosystems", []string{"all"}, "ecosystems to configure: npm, pypi, go, cargo, gem, or all")
	fl.StringVarP(&f.output, "output", "o", "dotenv", "output format: dotenv (NAME=value, for $GITHUB_ENV), sh (export lines, for eval) or json")
	return cmd
}

func runCIEnv(env Env, f *ciEnvFlags) error {
	if f.output != "dotenv" && f.output != "sh" && f.output != "json" {
		return usagef("--output %q: use dotenv, sh or json", f.output)
	}
	ecos, err := ecosystems(f.ecosystems)
	if err != nil {
		return err
	}
	t, err := f.resolve(env, true)
	if err != nil {
		return err
	}
	dir, err := f.absolute(env, f.ciDir(env))
	if err != nil {
		return err
	}
	plan := clientcfg.CI(t, ecos, dir)
	written, err := apply(env, f, plan)
	if err != nil {
		return err
	}
	who := "anonymously"
	if t.Identity.Project != "" {
		who = "as " + t.Identity.String()
	}
	_, _ = fmt.Fprintf(env.Stderr, "airlockctl: %s fetch through %s %s; wrote %s\n",
		joinEcos(ecos), t.URL, who, strings.Join(written, ", "))
	return printPlan(env.Stdout, f.output, plan, written)
}

func (f *ciEnvFlags) ciDir(env Env) string {
	switch {
	case f.dir != "":
		return f.dir
	case env.get("RUNNER_TEMP") != "":
		return filepath.Join(env.get("RUNNER_TEMP"), "airlock")
	default:
		return filepath.Join(os.TempDir(), "airlock")
	}
}

func (f *ciEnvFlags) cargoConfig(env Env) (string, error) {
	home := f.cargoHome
	if home == "" {
		home = env.get("CARGO_HOME")
	}
	if home == "" {
		if env.Home == "" {
			return "", errors.New("cannot find Cargo's home: pass --cargo-home or set CARGO_HOME")
		}
		home = filepath.Join(env.Home, ".cargo")
	}
	home, err := f.absolute(env, home)
	return filepath.Join(home, "config.toml"), err
}

// apply writes the plan's files, owner-only because they hold
// credentials, and merges Cargo's block. It returns the paths written.
func apply(env Env, f *ciEnvFlags, plan clientcfg.Plan) ([]string, error) {
	var written []string
	for _, file := range plan.Files {
		if err := writePrivate(file.Path, file.Content); err != nil {
			return nil, err
		}
		written = append(written, file.Path)
	}
	if plan.CargoConfig == "" {
		return written, nil
	}
	path, err := f.cargoConfig(env)
	if err != nil {
		return nil, err
	}
	old, err := os.ReadFile(path) //nolint:gosec // G304: the user's own Cargo config, by design.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	merged, err := clientcfg.MergeCargoBlock(string(old), plan.CargoConfig)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: Cargo's home is the user's.
		return nil, fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(merged), 0o644); err != nil { //nolint:gosec // G306: holds no secrets.
		return nil, fmt.Errorf("write %s: %w", path, err)
	}
	return append(written, path), nil
}

func writePrivate(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	// WriteFile keeps the mode of a file that already existed.
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	return nil
}

func printPlan(w io.Writer, format string, plan clientcfg.Plan, written []string) error {
	var b strings.Builder
	switch format {
	case "json":
		return writeJSON(w, struct {
			Env   []clientcfg.Var `json:"env"`
			Files []string        `json:"files"`
		}{plan.Env, written})
	case "sh":
		for _, v := range plan.Env {
			fmt.Fprintf(&b, "export %s=%s\n", v.Name, shQuote(v.Value))
		}
	default:
		for _, v := range plan.Env {
			if strings.ContainsAny(v.Value, "\r\n") {
				return fmt.Errorf("%s contains a newline, which dotenv cannot hold", v.Name)
			}
			fmt.Fprintf(&b, "%s=%s\n", v.Name, v.Value)
		}
	}
	return writeOut(w, b.String())
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func joinEcos(ecos []clientcfg.Ecosystem) string {
	s := make([]string, len(ecos))
	for i, e := range ecos {
		s[i] = string(e)
	}
	return strings.Join(s, ", ")
}
