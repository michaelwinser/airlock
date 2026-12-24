// Command devcert writes the development CA, the edge certificate and
// the snapshot signing key into a directory (default deploy/compose/.certs), regenerating them when missing
// or near expiry. `make up` runs it.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/michaelwinser/airlock/test/devcert"
)

func main() {
	dir := flag.String("dir", "deploy/compose/.certs", "output directory")
	flag.Parse()
	made, err := devcert.Ensure(*dir, devcert.Hosts, time.Now())
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "devcert:", err) // Exiting anyway.
		os.Exit(1)
	}
	if made {
		_, _ = fmt.Fprintf(os.Stderr, "devcert: wrote a new development CA and certificate to %s\n", *dir) // Informational.
	}
	made, err = devcert.EnsureSigningKey(*dir)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "devcert:", err) // Exiting anyway.
		os.Exit(1)
	}
	if made {
		_, _ = fmt.Fprintf(os.Stderr, "devcert: wrote a new snapshot signing key to %s\n", *dir) // Informational.
	}
}
