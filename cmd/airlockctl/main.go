// Command airlockctl is the Airlock command-line client. Per
// ARCH-LAYOUT-4, main contains wiring only; the commands are in
// internal/ctl/cli.
package main

import (
	"os"

	"github.com/michaelwinser/airlock/internal/ctl/cli"
)

func main() {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "" // Commands that need it say so.
	}
	os.Exit(cli.Run(os.Args[1:], cli.Env{
		Stdout: os.Stdout,
		Stdin:  os.Stdin,
		Stderr: os.Stderr,
		Lookup: os.LookupEnv,
		Home:   home,
		Getwd:  os.Getwd,
	}))
}
