// Command airlock-edge is the Airlock data-plane edge: in M1, the gateway
// that admits package clients that name their project (docs/ROADMAP.md).
// Per ARCH-LAYOUT-4, main contains wiring only; see internal/edge/app.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/michaelwinser/airlock/internal/edge/app"
	"github.com/michaelwinser/airlock/internal/edge/edgeconfig"
	"github.com/michaelwinser/airlock/internal/shared/buildinfo"
	"github.com/michaelwinser/airlock/internal/shared/clock"
)

func main() {
	version := flag.Bool("version", false, "print version and exit")
	configPath := flag.String("config", "", "YAML configuration file (AIRLOCK_* environment variables override it)")
	flag.Parse()
	if *version {
		// Nothing useful can be done if stdout is unwritable (CODE-ERR-1).
		_, _ = fmt.Fprintln(os.Stdout, "airlock-edge", buildinfo.Get())
		return
	}
	// Application logs go to stderr; stdout is the request log by default.
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("binary", "airlock-edge", "version", buildinfo.Get().Version)
	cfg, err := edgeconfig.Load(*configPath, os.LookupEnv)
	if err != nil {
		log.Error("configuration rejected", "err", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.Run(ctx, app.Options{Config: cfg, Log: log, Stdout: os.Stdout, Clock: clock.Real{}}); err != nil {
		log.Error("edge stopped", "err", err)
		stop()
		os.Exit(1)
	}
}
