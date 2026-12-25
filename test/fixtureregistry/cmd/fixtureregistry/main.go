// Command fixtureregistry serves the default fixture catalog for tests.
// See package fixtureregistry for the routes.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/michaelwinser/airlock/test/fixtureregistry"
)

func main() {
	listen := flag.String("listen", ":8081", "address to listen on")
	baseURL := flag.String("base-url", "http://localhost:8081", "URL clients use to reach this server, without a trailing slash")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*listen, *baseURL, logger); err != nil {
		logger.Error("fixture registry stopped", "err", err)
		os.Exit(1)
	}
}

func run(listen, baseURL string, logger *slog.Logger) error {
	srv, err := fixtureregistry.New(fixtureregistry.Options{
		BaseURL: baseURL,
		Catalog: fixtureregistry.DefaultCatalog(),
		Now:     time.Now(),
	})
	if err != nil {
		return err //nolint:wrapcheck // already wrapped with context by New.
	}
	osv, err := fixtureregistry.NewOSV(time.Now)
	if err != nil {
		return err //nolint:wrapcheck // already wrapped with context by NewOSV.
	}
	mux := http.NewServeMux()
	mux.Handle("/osv/", osv)
	mux.Handle("/webhooks/", &fixtureregistry.Webhooks{})
	mux.Handle("/dtrack/", &fixtureregistry.DTrack{})
	scanner := &fixtureregistry.Scanner{}
	mux.Handle("/scan", scanner)
	mux.Handle("/scan/", scanner)
	mux.Handle("/_fixture/publish", srv.PublishHandler(time.Now))
	mux.Handle("/", srv)
	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           logRequests(logger, mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- httpSrv.ListenAndServe() }()
	logger.Info("fixture registry listening", "listen", listen, "base_url", baseURL, "documents", len(srv.Paths()))

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		return err //nolint:wrapcheck // top-level shutdown error, logged by main.
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		logger.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status)
	})
}
