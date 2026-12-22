// Command airlockctl is the Airlock command-line client.
//
// It is a placeholder until its roadmap milestone (docs/ROADMAP.md). Per
// ARCH-LAYOUT-4, main contains wiring only.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/michaelwinser/airlock/internal/shared/buildinfo"
)

func main() {
	version := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *version {
		// Nothing useful can be done if stdout is unwritable (CODE-ERR-1).
		_, _ = fmt.Fprintln(os.Stdout, "airlockctl", buildinfo.Get())
		return
	}
	_, _ = fmt.Fprintln(os.Stderr, "airlockctl: not implemented yet; see docs/ROADMAP.md")
	os.Exit(1)
}
