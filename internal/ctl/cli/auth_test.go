package cli_test

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/michaelwinser/airlock/internal/ctl/cli"
)

func TestHashPassword(t *testing.T) {
	t.Parallel()
	run := func(stdin string) (int, string, string) {
		var out, errb bytes.Buffer
		code := cli.Run([]string{"auth", "hash-password"}, cli.Env{
			Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(stdin), Home: t.TempDir(),
			Lookup: func(string) (string, bool) { return "", false },
		})
		return code, out.String(), errb.String()
	}
	code, out, _ := run("correct horse battery\nignored\n")
	if code != 0 || bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(out)), []byte("correct horse battery")) != nil {
		t.Errorf("hash: %d %q", code, out)
	}
	if code, _, stderr := run("short\n"); code != 2 || !strings.Contains(stderr, "at least 12 characters") {
		t.Errorf("short: %d %q", code, stderr)
	}
}
