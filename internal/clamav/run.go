package clamav

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the adapter's configuration, from the environment.
type Config struct {
	Listen   string        // AIRLOCK_CLAMAV_LISTEN, default :8080
	Clamd    string        // AIRLOCK_CLAMAV_CLAMD: tcp://host:port or unix:///path; default tcp://127.0.0.1:3310
	Token    string        // read from AIRLOCK_CLAMAV_TOKEN_FILE, if set
	MaxBytes int64         // AIRLOCK_CLAMAV_MAX_BYTES, default 100 MiB
	Timeout  time.Duration // AIRLOCK_CLAMAV_TIMEOUT, default 20s
}

// ConfigFrom reads the configuration with lookup, such as os.LookupEnv.
func ConfigFrom(lookup func(string) (string, bool)) (Config, error) {
	get := func(k, def string) string {
		if v, ok := lookup(k); ok && v != "" {
			return v
		}
		return def
	}
	c := Config{Listen: get("AIRLOCK_CLAMAV_LISTEN", ":8080"), Clamd: get("AIRLOCK_CLAMAV_CLAMD", "tcp://127.0.0.1:3310")}
	var errs []error
	n, err := strconv.ParseInt(get("AIRLOCK_CLAMAV_MAX_BYTES", strconv.Itoa(100<<20)), 10, 64)
	if err != nil || n <= 0 {
		errs = append(errs, errors.New("AIRLOCK_CLAMAV_MAX_BYTES: want a positive number of bytes"))
	}
	c.MaxBytes = n
	if c.Timeout, err = time.ParseDuration(get("AIRLOCK_CLAMAV_TIMEOUT", "20s")); err != nil || c.Timeout <= 0 {
		errs = append(errs, errors.New("AIRLOCK_CLAMAV_TIMEOUT: want a duration such as 20s"))
	}
	if _, _, err := c.clamd(); err != nil {
		errs = append(errs, err)
	}
	if f := get("AIRLOCK_CLAMAV_TOKEN_FILE", ""); f != "" {
		b, err := os.ReadFile(f) //nolint:gosec // G304: the operator names the file.
		if err != nil {
			errs = append(errs, fmt.Errorf("AIRLOCK_CLAMAV_TOKEN_FILE: %w", err))
		}
		c.Token = strings.TrimSpace(string(b))
	}
	return c, errors.Join(errs...)
}

// clamd is the network and address of AIRLOCK_CLAMAV_CLAMD.
func (c Config) clamd() (string, string, error) {
	u, err := url.Parse(c.Clamd)
	switch {
	case err != nil:
	case u.Scheme == "tcp" && u.Host != "":
		return "tcp", u.Host, nil
	case u.Scheme == "unix" && u.Path != "":
		return "unix", u.Path, nil
	}
	return "", "", errors.New("AIRLOCK_CLAMAV_CLAMD: want tcp://host:port or unix:///path")
}

// Run serves the adapter until ctx is done.
func Run(ctx context.Context, c Config, log *slog.Logger) error {
	network, addr, err := c.clamd()
	if err != nil {
		return err
	}
	s := New(Options{
		Network: network, Address: addr, Token: c.Token, MaxBytes: c.MaxBytes, Timeout: c.Timeout, Log: log,
		HTTP: &http.Client{Timeout: c.Timeout, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4}},
	})
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, WriteTimeout: c.Timeout + 10*time.Second}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	log.InfoContext(ctx, "airlock-clamav serving", "listen", l.Addr().String(), "clamd", c.Clamd)
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
