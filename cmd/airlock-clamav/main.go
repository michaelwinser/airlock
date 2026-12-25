// Command airlock-clamav is the reference artifact scanner (ADR-0018): it
// speaks the engine's scanner contract at /scan and has clamd scan each
// artifact. Add it to an edge's admission.scanners. Per ARCH-LAYOUT-4,
// main contains wiring only; see internal/clamav.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/michaelwinser/airlock/internal/clamav"
	"github.com/michaelwinser/airlock/internal/shared/buildinfo"
)

func main() {
	version := flag.Bool("version", false, "print version and exit")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(flag.CommandLine.Output(), "usage: airlock-clamav\n\n"+
			"Configured by AIRLOCK_CLAMAV_LISTEN, AIRLOCK_CLAMAV_CLAMD, AIRLOCK_CLAMAV_TOKEN_FILE, AIRLOCK_CLAMAV_MAX_BYTES and AIRLOCK_CLAMAV_TIMEOUT (docs/configuration.md).")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *version {
		_, _ = fmt.Fprintln(os.Stdout, "airlock-clamav", buildinfo.Get())
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("binary", "airlock-clamav", "version", buildinfo.Get().Version)
	cfg, err := clamav.ConfigFrom(os.LookupEnv)
	if err != nil {
		log.Error("configuration rejected", "err", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := clamav.Run(ctx, cfg, log); err != nil {
		log.Error("airlock-clamav stopped", "err", err)
		stop()
		os.Exit(1)
	}
}
