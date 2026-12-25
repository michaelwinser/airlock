// Package cli is airlockctl's command tree (CODE-CLI-1).
//
// Exit codes: 0 on success, 1 when the command failed, 2 on a usage error
// (bad flags, arguments or values).
package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/clock"

	"github.com/spf13/cobra"

	"github.com/michaelwinser/airlock/internal/shared/buildinfo"
)

// Lookup reads an environment variable, like os.LookupEnv.
type Lookup func(string) (string, bool)

// Env is what a command may touch outside its arguments.
type Env struct {
	Stdout, Stderr io.Writer
	// Stdin is standard input, for commands that read it; nil is empty.
	Stdin  io.Reader
	Lookup Lookup
	// Home is the user's home directory, or "" if unknown.
	Home string
	// Getwd returns the working directory, for relative paths in flags.
	Getwd func() (string, error)
	// Clock gives build start and end times; nil is the real clock.
	Clock clock.Clock
}

func (e Env) now() time.Time {
	if e.Clock == nil {
		return clock.Real{}.Now()
	}
	return e.Clock.Now()
}

func (e Env) get(name string) string {
	v, _ := e.Lookup(name)
	return v
}

// usageError marks errors that exit 2.
type usageError struct{ err error }

func (u usageError) Error() string { return u.err.Error() }
func (u usageError) Unwrap() error { return u.err }

func usagef(format string, args ...any) error {
	return usageError{fmt.Errorf(format, args...)}
}

// Run executes airlockctl with args (without the program name) and returns
// the exit code.
func Run(args []string, env Env) int {
	root := newRoot(env)
	root.SetArgs(args)
	err := root.Execute()
	if err == nil {
		return 0
	}
	// Diagnostics go to stderr (CODE-CLI-1); nothing useful can be done if
	// stderr is unwritable (CODE-ERR-1).
	_, _ = fmt.Fprintln(env.Stderr, "airlockctl:", err)
	var u usageError
	if errors.As(err, &u) || isCobraUsage(err) {
		return 2
	}
	return 1
}

// isCobraUsage recognizes Cobra's own argument errors, which it does not
// type: unknown commands and wrong argument counts.
func isCobraUsage(err error) bool {
	s := err.Error()
	return strings.HasPrefix(s, "unknown command") || strings.Contains(s, "arg(s)")
}

func newRoot(env Env) *cobra.Command {
	root := &cobra.Command{
		Use:           "airlockctl",
		Short:         "Airlock command-line client",
		Long:          "airlockctl configures package clients for Airlock and queries its control plane.",
		Version:       buildinfo.Get().String(),
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })
	root.AddCommand(newSetup(env), newCI(env), newStatus(env), newProject(env), newEdge(env), newPackage(env), newUsage(env), newBuild(env), newAnomaly(env), newSettings(env), newVulns(env), newFindings(env), newAdvisory(env), newPolicy(env), newDecision(env), newWhy(env), newSBOM(env),
		newPending(env), newDecide(env, true), newDecide(env, false), newRequest(env), newWaiver(env), newVEX(env), newDTrack(env), newExport(env), newLedger(env), newReport(env), newTop(env), newAuth(env))
	return root
}
