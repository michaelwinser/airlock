//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"testing"
	"time"
)

var installedLine = regexp.MustCompile(`(?m)^AIRLOCK_E2E_INSTALLED=(\S*)\s*$`)

// install runs the client's script in a fresh container, naming identity
// (none if empty), and returns the version it reports. On failure the
// error holds the client's output.
func install(t *testing.T, tc installCase, identity string) (string, error) {
	t.Helper()
	args := compose("run", "--rm", "--no-deps",
		"-e", "PKG="+tc.pkg, "-e", "VERSION="+tc.version, "-e", "AIRLOCK_IDENTITY="+identity)
	for _, e := range tc.env {
		args = append(args, "-e", e)
	}
	args = append(args, "client-"+tc.client)
	stdout, stderr, err := docker(t, 10*time.Minute, args...)
	if err != nil {
		return "", fmt.Errorf("%w\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	m := installedLine.FindStringSubmatch(stdout)
	if m == nil {
		return "", fmt.Errorf("no AIRLOCK_E2E_INSTALLED line:\n%s\nstderr:\n%s", stdout, stderr)
	}
	return m[1], nil
}

// decodeJSON decodes a 200 response's body into v. The caller closes it.
func decodeJSON(resp *http.Response, v any) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", resp.Request.URL, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		return errors.Join(fmt.Errorf("decode %s", resp.Request.URL), err)
	}
	return nil
}
