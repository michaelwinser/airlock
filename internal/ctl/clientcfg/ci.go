package clientcfg

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Var is one environment variable.
type Var struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// File is a file to write. Files hold credentials, so callers create them
// readable by the owner only.
type File struct {
	Path    string `json:"path"`
	Content string `json:"-"`
}

// Plan is what a CI job needs: variables to export and files to write.
type Plan struct {
	Env   []Var  `json:"env"`
	Files []File `json:"files"`
	// CargoConfig is the block to merge into $CARGO_HOME/config.toml with
	// MergeCargoBlock, or empty. Cargo reads source replacement only from
	// config files, never from environment variables.
	CargoConfig string `json:"-"`
}

// File names inside the CI directory.
const (
	NPMRCFile  = "npmrc"
	NetrcFile  = "netrc"
	BundleFile = "bundle-config"
)

// CI returns the configuration for ecos, with generated files under dir.
// Each client reads its file through a variable, so nothing in the
// repository or the user's own configuration files changes, except Cargo's
// marked block (see Plan.CargoConfig).
func CI(t Target, ecos []Ecosystem, dir string) Plan {
	var p Plan
	for _, e := range ecos {
		switch e {
		case NPM:
			ciNPM(t, dir, &p)
		case PyPI:
			ciPyPI(t, &p)
		case Go:
			ciGo(t, dir, &p)
		case Cargo:
			ciCargo(t, &p)
		case Gem:
			ciGem(t, dir, &p)
		}
	}
	if t.CAFile != "" {
		p.Env = append(p.Env, caVars(ecos, t.CAFile)...)
	}
	return p
}

func (p *Plan) env(name, value string) { p.Env = append(p.Env, Var{name, value}) }

func ciNPM(t Target, dir string, p *Plan) {
	f := filepath.Join(dir, NPMRCFile)
	p.Files = append(p.Files, File{Path: f, Content: npmrc(t)})
	p.env("NPM_CONFIG_USERCONFIG", f)
}

func ciPyPI(t Target, p *Plan) {
	index := pipIndex(t)
	p.env("PIP_INDEX_URL", index)
	p.env("UV_DEFAULT_INDEX", index)
}

func ciGo(t Target, dir string, p *Plan) {
	// No ",direct": nothing may bypass the edge (DESIGN §5.2).
	p.env("GOPROXY", t.base(Go, false))
	if t.anonymous() {
		return
	}
	f := filepath.Join(dir, NetrcFile)
	p.Files = append(p.Files, File{Path: f, Content: netrc(t)})
	p.env("NETRC", f)
}

func ciCargo(t Target, p *Plan) {
	p.CargoConfig = cargoSources(t)
	// Cargo sends a token only through a credential provider; cargo:token
	// reads CARGO_REGISTRIES_<NAME>_TOKEN. Set even when anonymous: if the
	// edge refuses, Cargo then says "no token found for `airlock`", not
	// that no credential provider is configured.
	p.env("CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS", "cargo:token")
	if !t.anonymous() {
		p.env("CARGO_REGISTRIES_AIRLOCK_TOKEN", t.Identity.String())
	}
}

func ciGem(t Target, dir string, p *Plan) {
	f := filepath.Join(dir, BundleFile)
	p.Files = append(p.Files, File{Path: f, Content: bundleConfig(t)})
	p.env("BUNDLE_USER_CONFIG", f)
}

// caVars points each client at an extra CA bundle. SSL_CERT_FILE serves Go
// and Ruby; it replaces the system roots, which is acceptable because these
// clients talk only to the edge.
func caVars(ecos []Ecosystem, ca string) []Var {
	names := map[Ecosystem][]string{
		NPM: {"NODE_EXTRA_CA_CERTS"}, PyPI: {"PIP_CERT", "SSL_CERT_FILE"},
		Go: {"SSL_CERT_FILE"}, Cargo: {"CARGO_HTTP_CAINFO"}, Gem: {"SSL_CERT_FILE"},
	}
	seen := map[string]bool{}
	var out []Var
	for _, e := range ecos {
		for _, n := range names[e] {
			if !seen[n] {
				seen[n] = true
				out = append(out, Var{n, ca})
			}
		}
	}
	return out
}

func npmrc(t Target) string {
	s := "registry=" + t.base(NPM, true) + "\n"
	if !t.anonymous() {
		// npm sends the token to every URL under this prefix, which covers
		// the tarball links the engine rewrites onto the edge.
		s += "//" + t.hostPath(NPM) + ":_authToken=" + t.Identity.String() + "\n"
	}
	return s
}

func pipIndex(t Target) string {
	index := t.base(PyPI, false) + "/simple/"
	if t.anonymous() {
		return index
	}
	return "https://" + t.userinfoName() + ":" + password + "@" + strings.TrimPrefix(index, "https://")
}

// netrc names the machine with its port, if any: Go matches the whole
// host:port (docs/ecosystems.md).
func netrc(t Target) string {
	return fmt.Sprintf("machine %s login %s password %s\n", t.URL.Host, t.Identity.String(), password)
}

func cargoSources(t Target) string {
	index := "sparse+" + t.base(Cargo, true)
	return "[source.crates-io]\nreplace-with = \"airlock\"\n\n" +
		"[source.airlock]\nregistry = \"" + index + "\"\n\n" +
		"[registries.airlock]\nindex = \"" + index + "\"\n"
}

// bundleConfig mirrors rubygems.org to the edge, so Gemfiles keep
// `source "https://rubygems.org"`, and gives the mirror credentials.
func bundleConfig(t Target) string {
	mirror := t.base(Gem, false)
	s := "---\n" + bundleKey("mirror.https://rubygems.org/") + ": \"" + mirror + "\"\n"
	if !t.anonymous() {
		s += bundleKey(mirror+"/") + ": \"" + t.userinfoName() + ":" + password + "\"\n"
	}
	return s
}

// bundleKey is Bundler's settings key for name: dots become "__", dashes
// "___", upper case, prefixed BUNDLE_.
func bundleKey(name string) string {
	name = strings.ReplaceAll(name, ".", "__")
	name = strings.ReplaceAll(name, "-", "___")
	return "BUNDLE_" + strings.ToUpper(name)
}
