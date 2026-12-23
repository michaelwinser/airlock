package gateway

import "strings"

// routes is the path allowlist toward the engine (ARCH-SEC-3): a path
// prefix per ecosystem, mapped to the ecosystem's PURL type. Anything else,
// including the engine's /ui, /api, /_internal, /health and /metrics, is
// refused. Ecosystems are added here as the expansion track enables them.
var routes = []struct{ prefix, ecosystem string }{
	{"/npm/", "npm"},
	{"/pypi/", "pypi"},
	{"/go/", "golang"},
	{"/cargo/", "cargo"},
	{"/gem/", "gem"},
}

// Ecosystems lists the ecosystems the gateway serves, for metric label
// pre-registration and documentation.
func Ecosystems() []string {
	out := make([]string, len(routes))
	for i, r := range routes {
		out[i] = r.ecosystem
	}
	return out
}

// route returns the ecosystem whose prefix path starts with and the rest
// of the path, or "" when no prefix matches.
func route(path string) (ecosystem, rest string) {
	for _, r := range routes {
		if rest, ok := strings.CutPrefix(path, r.prefix); ok {
			return r.ecosystem, rest
		}
	}
	return "", ""
}

// cargoConfigPath is the sparse index configuration document (cargo.go).
const cargoConfigPath = "/cargo/config.json"
