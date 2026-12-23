package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michaelwinser/airlock/internal/ctl/cli"
)

type run struct {
	code           int
	stdout, stderr string
}

func airlockctl(t *testing.T, vars map[string]string, args ...string) run {
	t.Helper()
	var out, errb bytes.Buffer
	home := t.TempDir()
	code := cli.Run(args, cli.Env{
		Stdout: &out, Stderr: &errb, Home: home,
		Lookup: func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
		Getwd:  func() (string, error) { return "/work", nil },
	})
	return run{code, out.String(), errb.String()}
}

func TestExitCodes(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		vars   map[string]string
		code   int
		stderr string
	}{
		{args: []string{"setup", "npm", "--url", "https://a.example", "--project", "p"}, code: 0},
		{args: []string{"setup"}, code: 2, stderr: "requires at least 1 arg"},
		{args: []string{"setup", "maven", "--url", "https://a.example", "--project", "p"}, code: 2, stderr: "unknown ecosystem"},
		{args: []string{"setup", "npm", "--project", "p"}, code: 2, stderr: "pass --url or set AIRLOCK_URL"},
		{args: []string{"setup", "npm", "--url", "https://a.example"}, code: 2, stderr: "no project"},
		{args: []string{"setup", "npm", "--url", "http://a.example", "--project", "p"}, code: 2, stderr: "https://"},
		{args: []string{"setup", "npm", "--url", "https://a.example", "--project", "Payments"}, code: 2, stderr: "invalid identity"},
		{args: []string{"setup", "npm", "--url", "https://a.example", "--project", "p", "--anonymous"}, code: 2, stderr: "--anonymous names no project"},
		{args: []string{"setup", "npm", "--bogus"}, code: 2, stderr: "unknown flag"},
		{args: []string{"setup", "npm", "-o", "yaml", "--url", "https://a.example", "--project", "p"}, code: 2, stderr: "use text or json"},
		{args: []string{"frobnicate"}, code: 2, stderr: "unknown command"},
		{args: []string{"setup", "npm"}, vars: map[string]string{"AIRLOCK_URL": "https://a.example", "AIRLOCK_PROJECT": "p"}, code: 0},
		// setup does not take CI defaults: a workstation is not a CI run.
		{args: []string{"setup", "npm", "--url", "https://a.example"}, vars: map[string]string{"GITHUB_REPOSITORY": "o/r"}, code: 2, stderr: "no project"},
	} {
		got := airlockctl(t, tc.vars, tc.args...)
		if got.code != tc.code || !strings.Contains(got.stderr, tc.stderr) {
			t.Errorf("airlockctl %s: exit %d, stderr %q; want exit %d, stderr containing %q",
				strings.Join(tc.args, " "), got.code, got.stderr, tc.code, tc.stderr)
		}
	}
}

func TestSetupJSON(t *testing.T) {
	got := airlockctl(t, nil, "setup", "golang,npm", "go", "-o", "json", "--url", "https://a.example", "--project", "p", "--build", "b1")
	var out []struct {
		Ecosystem string
		Snippets  []struct{ Where, Content string }
	}
	if err := json.Unmarshal([]byte(got.stdout), &out); err != nil {
		t.Fatalf("%v\n%s", err, got.stdout)
	}
	if len(out) != 2 || out[0].Ecosystem != "go" || out[1].Ecosystem != "npm" {
		t.Fatalf("ecosystems = %+v, want go then npm, once each", out)
	}
	if !strings.Contains(out[0].Snippets[1].Content, "login p~b1 password x") {
		t.Errorf("go snippets = %+v", out[0].Snippets)
	}
}

func TestCIEnvUsesActionsDefaultsAndWritesPrivateFiles(t *testing.T) {
	dir, cargo := t.TempDir(), t.TempDir()
	vars := map[string]string{
		"AIRLOCK_URL": "https://airlock.example", "GITHUB_REPOSITORY": "Acme/Payments-API",
		"GITHUB_RUN_ID": "4242", "RUNNER_TEMP": dir, "CARGO_HOME": cargo,
	}
	got := airlockctl(t, vars, "ci", "env")
	if got.code != 0 {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, "CARGO_REGISTRIES_AIRLOCK_TOKEN=acme/payments-api~run-4242\n") {
		t.Errorf("project and build not taken from the Actions run:\n%s", got.stdout)
	}
	if !strings.Contains(got.stderr, "as acme/payments-api~run-4242") {
		t.Errorf("stderr does not say who: %q", got.stderr)
	}
	for _, name := range []string{"npmrc", "netrc", "bundle-config"} {
		fi, err := os.Stat(filepath.Join(dir, "airlock", name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600: it holds credentials", name, fi.Mode().Perm())
		}
	}
	config, err := os.ReadFile(filepath.Join(cargo, "config.toml"))
	if err != nil || !strings.Contains(string(config), `replace-with = "airlock"`) {
		t.Errorf("cargo config = %q, %v", config, err)
	}
	// Flags beat the Actions defaults; a second run replaces Cargo's block.
	got = airlockctl(t, vars, "ci", "env", "--project", "other", "--build", "b2")
	if got.code != 0 || !strings.Contains(got.stdout, "TOKEN=other~b2\n") {
		t.Errorf("exit %d, stdout:\n%s", got.code, got.stdout)
	}
	again, err := os.ReadFile(filepath.Join(cargo, "config.toml"))
	if err != nil || !bytes.Equal(config, again) {
		t.Errorf("second run changed cargo config:\n%s", again)
	}
}

func TestCIEnvRefusesConflictingCargoConfig(t *testing.T) {
	cargo := t.TempDir()
	if err := os.WriteFile(filepath.Join(cargo, "config.toml"), []byte("[source.crates-io]\nreplace-with = \"corp\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := airlockctl(t, nil, "ci", "env", "--url", "https://a.example", "--project", "p", "--dir", t.TempDir(), "--cargo-home", cargo)
	if got.code != 1 || !strings.Contains(got.stderr, "[source.crates-io] is already defined") {
		t.Errorf("exit %d, stderr %q; want 1 and the conflict", got.code, got.stderr)
	}
	got = airlockctl(t, nil, "ci", "env", "--url", "https://a.example", "--project", "p", "--dir", t.TempDir(), "--cargo-home", cargo, "--ecosystems", "npm,pypi")
	if got.code != 0 || strings.Contains(got.stdout, "CARGO") {
		t.Errorf("without cargo: exit %d, stdout %q", got.code, got.stdout)
	}
}

// The sh output must survive a real shell, quotes and all.
func TestCIEnvShellOutputEvaluates(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	got := airlockctl(t, nil, "ci", "env", "-o", "sh", "--url", "https://a.example", "--project", "team/p", "--build", "b-1",
		"--dir", t.TempDir(), "--cargo-home", t.TempDir(), "--ca-file", "certs/ca.crt", "--ecosystems", "pypi,cargo")
	if got.code != 0 {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	out, err := exec.CommandContext(t.Context(), sh, "-c", got.stdout+`printf '%s|%s|%s' "$PIP_INDEX_URL" "$CARGO_REGISTRIES_AIRLOCK_TOKEN" "$CARGO_HTTP_CAINFO"`).Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, got.stdout)
	}
	want := "https://team%2Fp~b-1:x@a.example/pypi/simple/|team/p~b-1|/work/certs/ca.crt"
	if string(out) != want {
		t.Errorf("evaluated %q, want %q", out, want)
	}
}

func TestCIEnvAnonymousAndJSON(t *testing.T) {
	got := airlockctl(t, nil, "ci", "env", "-o", "json", "--anonymous", "--url", "https://a.example", "--dir", t.TempDir(), "--cargo-home", t.TempDir())
	if got.code != 0 {
		t.Fatalf("exit %d: %s", got.code, got.stderr)
	}
	var out struct {
		Env   []struct{ Name, Value string }
		Files []string
	}
	if err := json.Unmarshal([]byte(got.stdout), &out); err != nil {
		t.Fatal(err)
	}
	for _, v := range out.Env {
		if strings.Contains(v.Name, "TOKEN") || v.Name == "NETRC" || strings.Contains(v.Value, "@") {
			t.Errorf("anonymous output names a credential: %s=%s", v.Name, v.Value)
		}
	}
	if len(out.Files) != 3 { // npmrc, bundle-config, cargo config.toml
		t.Errorf("files = %v", out.Files)
	}
}
