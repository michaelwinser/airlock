package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/michaelwinser/airlock/internal/shared/password"
)

func newAuth(env Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Accounts for people who sign in to the web UI",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "hash-password",
		Short: "Print a bcrypt hash of a password, for the users file",
		Long: "hash-password reads a password (asking twice, without echo, on a terminal; otherwise the first\n" +
			"line of standard input) and prints its bcrypt hash for a user's password_hash in the users file\n" +
			"(auth.users_file, docs/configuration.md). It contacts no server.",
		Example: "  airlockctl auth hash-password\n  printf '%s\\n' \"$PASSWORD\" | airlockctl auth hash-password",
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			pw, err := readPassword(env)
			if err != nil {
				return err
			}
			h, err := password.Hash(pw)
			if err != nil {
				return usagef("%s", err)
			}
			return writeOut(env.Stdout, h+"\n")
		},
	})
	return cmd
}

// readPassword asks for a password twice on a terminal, or reads the
// first line of standard input.
func readPassword(env Env) (string, error) {
	if f, ok := env.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		ask := func(prompt string) (string, error) {
			if err := writeOut(env.Stderr, prompt); err != nil {
				return "", err
			}
			b, err := term.ReadPassword(int(f.Fd()))
			_ = writeOut(env.Stderr, "\n")
			if err != nil {
				return "", fmt.Errorf("read password: %w", err)
			}
			return string(b), nil
		}
		pw, err := ask("Password: ")
		if err != nil {
			return "", err
		}
		again, err := ask("Again: ")
		if err != nil {
			return "", err
		}
		if pw != again {
			return "", usagef("the passwords differ")
		}
		return pw, nil
	}
	if env.Stdin == nil {
		return "", usagef("no password: give one on standard input")
	}
	line, err := bufio.NewReader(io.LimitReader(env.Stdin, 1024)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read password: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}
