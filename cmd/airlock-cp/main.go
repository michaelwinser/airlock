// Command airlock-cp is the Airlock control plane (DESIGN §4.3). Per
// ARCH-LAYOUT-4, main contains wiring only; see internal/cp/app.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/michaelwinser/airlock/internal/cp/app"
	"github.com/michaelwinser/airlock/internal/cp/cpconfig"
	"github.com/michaelwinser/airlock/internal/shared/buildinfo"
	"github.com/michaelwinser/airlock/internal/shared/clock"
)

func main() {
	version := flag.Bool("version", false, "print version and exit")
	configPath := flag.String("config", "", "YAML configuration file (AIRLOCK_* environment variables override it)")
	flag.Parse()
	if *version {
		// Nothing useful can be done if stdout is unwritable (CODE-ERR-1).
		_, _ = fmt.Fprintln(os.Stdout, "airlock-cp", buildinfo.Get())
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("binary", "airlock-cp", "version", buildinfo.Get().Version)
	cfg, err := cpconfig.Load(*configPath, os.LookupEnv)
	if err != nil {
		log.Error("configuration rejected", "err", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.Run(ctx, app.Options{Config: cfg, Log: log, Clock: clock.Real{}}); err != nil {
		log.Error("control plane stopped", "err", err)
		stop()
		os.Exit(1)
	}
}
