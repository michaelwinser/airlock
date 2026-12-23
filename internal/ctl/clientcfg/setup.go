package clientcfg

import (
	"fmt"
	"strings"
)

// Snippet is configuration for a person to add somewhere.
type Snippet struct {
	Where   string `json:"where"`   // a file, or where to run commands or set variables
	Content string `json:"content"` // ends with a newline
}

// Instructions is what `airlockctl setup` prints for one ecosystem.
type Instructions struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Snippets  []Snippet `json:"snippets"`
	Notes     []string  `json:"notes,omitempty"`
}

const envWhere = "the shell profile or CI job environment"

// Setup returns the configuration of DESIGN §5.2 for e, as a person would
// add it to a project or a workstation.
func Setup(t Target, e Ecosystem) Instructions {
	in := Instructions{Ecosystem: e}
	add := func(where, content string) { in.Snippets = append(in.Snippets, Snippet{where, content}) }
	switch e {
	case NPM:
		add("the project's .npmrc, or ~/.npmrc", npmrc(t))
		in.Notes = append(in.Notes, "Package-lock files that name registry.npmjs.org keep working: npm rewrites that host to the configured registry.")
	case PyPI:
		add(envWhere, "export PIP_INDEX_URL='"+pipIndex(t)+"'\n")
		in.Notes = append(in.Notes, "Use the index URL, never an extra index URL: pip would fall back to pypi.org.",
			"When Airlock refuses, pip says only \"from versions: none\"; pip -v shows the reason.")
	case Go:
		add(envWhere, "export GOPROXY="+t.base(Go, false)+"\n")
		if !t.anonymous() {
			add("~/.netrc (mode 0600)", netrc(t))
		}
		in.Notes = append(in.Notes, "Do not add \",direct\" to GOPROXY: modules would bypass Airlock.")
	case Cargo:
		add("the project's .cargo/config.toml, or ~/.cargo/config.toml", cargoSources(t)+
			"\n[registry]\nglobal-credential-providers = [\"cargo:token\"]\n")
		if !t.anonymous() {
			add(envWhere, "export CARGO_REGISTRIES_AIRLOCK_TOKEN='"+t.Identity.String()+"'\n")
		}
	case Gem:
		mirror := t.base(Gem, false)
		s := "bundle config set --global mirror.https://rubygems.org " + mirror + "\n"
		if !t.anonymous() {
			s += "bundle config set --global " + mirror + "/ '" + t.userinfoName() + ":" + password + "'\n"
		}
		add("a shell, once per machine", s)
		in.Notes = append(in.Notes, "Gemfiles keep source \"https://rubygems.org\": Bundler uses the mirror.")
	}
	if t.CAFile != "" {
		var s strings.Builder
		for _, v := range caVars([]Ecosystem{e}, t.CAFile) {
			fmt.Fprintf(&s, "export %s='%s'\n", v.Name, v.Value)
		}
		add(envWhere, s.String())
	}
	return in
}
