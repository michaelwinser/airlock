//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

// installCase is one package to install through the edge with one client.
type installCase struct {
	client    string // compose service suffix and script name
	ecosystem string // the edge's ecosystem (a PURL type)
	engineEco string // the engine's metric label for it
	pkg       string
	version   string
	artifact  *regexp.Regexp // matches the path of the downloaded file
	refused   string         // what the client prints when it has no identity
	env       []string
}

var (
	npmTarball = regexp.MustCompile(`^/npm/.+/-/.+\.tgz$`)
	pypiFile   = regexp.MustCompile(`^/pypi/packages/.+\.(whl|tar\.gz)$`)
	goZip      = regexp.MustCompile(`^/go/.+/@v/.+\.zip$`)
	crate      = regexp.MustCompile(`^/cargo/(crates/.+/download|.+\.crate)$`)
	gemFile    = regexp.MustCompile(`^/gem/gems/.+\.gem$`)
)

func cases() []installCase {
	pkgs := map[string][2]string{ // fixtures, then public: package and version
		"npm": {"airlock-fixture-hello 1.1.0", "is-number 7.0.0"}, "pypi": {"airlock-fixture-hello 1.1.0", "six 1.17.0"},
		"golang": {"fixtures.airlock.test/hello v1.1.0", "rsc.io/quote v1.5.2"}, "cargo": {"airlock-fixture-hello 1.1.0", "itoa 1.0.11"},
		"gem": {"airlock-fixture-hello 1.1.0", "rainbow 3.1.1"}, // rainbow: not a Ruby default gem, so Bundler downloads it.
	}
	pick := func(client string) (string, string) {
		i := 0
		if mode() == "public" {
			i = 1
		}
		p, v, _ := strings.Cut(pkgs[client][i], " ")
		return p, v
	}
	var out []installCase
	for _, c := range []installCase{
		{client: "npm", ecosystem: "npm", engineEco: "npm", artifact: npmTarball, refused: "airlockctl setup npm"},
		{client: "pypi", ecosystem: "pypi", engineEco: "pypi", artifact: pypiFile, refused: "from versions: none"},
		{client: "golang", ecosystem: "golang", engineEco: "golang", artifact: goZip, refused: "airlockctl setup golang", env: []string{"GONOSUMDB=fixtures.airlock.test"}},
		{client: "cargo", ecosystem: "cargo", engineEco: "cargo", artifact: crate, refused: "no token found for `airlock`"},
		{client: "gem", ecosystem: "gem", engineEco: "rubygems", artifact: gemFile, refused: "Authentication is required"},
	} {
		c.pkg, c.version = pick(c.client)
		out = append(out, c)
	}
	return out
}

// TestInstallWithIdentity is M1's main exit criterion (and keeps M0's):
// every client installs through the edge naming its project and build;
// every request it makes, metadata and artifact downloads alike, is
// recorded with that identity; and a second install from an empty client
// cache is served from the engine's cache. It also carries M2's first:
// within 30 s the control plane lists the project and both builds as
// users of the installed version.
func TestInstallWithIdentity(t *testing.T) {
	logStart := len(requestLog(t))
	run := fmt.Sprintf("run%d", time.Now().UnixNano())
	// The group returns once its parallel subtests have finished.
	t.Run("clients", func(t *testing.T) {
		for _, tc := range cases() {
			t.Run(tc.client, func(t *testing.T) {
				t.Parallel()
				installTwice(t, tc, "e2e-"+tc.client, run)
			})
		}
	})
	if !t.Failed() {
		recs := since(t, logStart)
		checkAttribution(t, recs, run)
		checkLedger(t, recs, run)
	}
}

// installTwice installs as two builds of project and checks the second is
// served from the engine's cache.
func installTwice(t *testing.T, tc installCase, project, run string) {
	t.Helper()
	{
		{
			if out, err := install(t, tc, project+"~"+run+"-1"); err != nil || out != tc.version {
				t.Fatalf("first install: got version %q (%v), want %q", out, err, tc.version)
			}
			before := artifactCounts(t, tc.engineEco)
			if out, err := install(t, tc, project+"~"+run+"-2"); err != nil || out != tc.version {
				t.Fatalf("second install: got version %q (%v), want %q", out, err, tc.version)
			}
			after := artifactCounts(t, tc.engineEco)
			if after.hits <= before.hits || after.misses != before.misses {
				t.Errorf("second install: engine artifact hits %v -> %v, misses %v -> %v; want served from cache",
					before.hits, after.hits, before.misses, after.misses)
			}
		}
	}
}

// checkAttribution: per ecosystem, both builds were recorded, including a
// download of the installed package and version for each (as classified
// by the edge), and nothing reached the engine without an
// identity. Cargo's first config.json probe is the one refusal expected:
// Cargo sends its token only after a 401 (docs/ecosystems.md).
func checkAttribution(t *testing.T, recs []record, run string) {
	t.Helper()
	for _, tc := range cases() {
		builds := map[string]bool{}
		for _, r := range recs {
			if r.Ecosystem == tc.ecosystem && checkRecord(t, tc, r, run) {
				builds[r.Build] = true
			}
		}
		for _, b := range []string{run + "-1", run + "-2"} {
			if !builds[b] {
				t.Errorf("%s: no download of %s %s recorded for build %s", tc.client, tc.pkg, tc.version, b)
			}
		}
	}
}

// checkRecord checks one of tc's records and reports whether it is a
// download of the installed package and version.
func checkRecord(t *testing.T, tc installCase, r record, run string) bool {
	t.Helper()
	switch {
	case r.Outcome == "no_identity" && tc.client == "cargo" && r.Path == "/cargo/config.json":
		return false
	case r.Outcome != "forwarded":
		t.Errorf("%s: request %s %s was %s (%d), want forwarded with an identity", tc.client, r.Method, r.Path, r.Outcome, r.Status)
		return false
	case r.Project != "e2e-"+tc.client || !strings.HasPrefix(r.Build, run+"-"):
		t.Errorf("%s: request %s recorded as %q~%q", tc.client, r.Path, r.Project, r.Build)
		return false
	case !tc.artifact.MatchString(r.Path):
		return false
	}
	// Every download is classified (internal/edge/classify); dependencies
	// are downloads too, on public registries.
	if r.Kind != "artifact" || !strings.HasPrefix(r.PURL, "pkg:"+tc.ecosystem+"/") || r.Version == "" {
		t.Errorf("%s: download %s classified as %q %q@%q, want an artifact", tc.client, r.Path, r.Kind, r.PURL, r.Version)
	}
	return r.PURL == "pkg:"+tc.ecosystem+"/"+tc.pkg && r.Version == tc.version
}

// TestInstallWithoutIdentityIsRefused: with no identity configured, every
// client fails, the edge records the refusal, and the client says why as
// far as it is able (pip cannot; docs/ecosystems.md).
func TestInstallWithoutIdentityIsRefused(t *testing.T) {
	logStart := len(requestLog(t))
	t.Run("clients", func(t *testing.T) {
		for _, tc := range cases() {
			t.Run(tc.client, func(t *testing.T) {
				t.Parallel()
				out, err := install(t, tc, "")
				if err == nil {
					t.Fatalf("install without identity succeeded (version %q)", out)
				}
				if !strings.Contains(err.Error(), tc.refused) {
					t.Errorf("client output does not contain %q:\n%v", tc.refused, err)
				}
			})
		}
	})
	checkRefused(t, since(t, logStart))
}

// checkRefused: per ecosystem, a refusal was recorded and nothing was
// forwarded.
func checkRefused(t *testing.T, recs []record) {
	t.Helper()
	{
		for _, tc := range cases() {
			refused := false
			for _, r := range recs {
				if r.Ecosystem != tc.ecosystem {
					continue
				}
				if r.Outcome == "forwarded" {
					t.Errorf("%s: %s reached the engine without an identity", tc.client, r.Path)
				}
				refused = refused || r.Outcome == "no_identity"
			}
			if !refused {
				t.Errorf("%s: no no_identity refusal recorded", tc.client)
			}
		}
	}
}

// TestRewrittenLinksWorkFromHost: the engine rewrites download links to
// the edge's URL, so a link must work from the host as well as from the
// client containers.
func TestRewrittenLinksWorkFromHost(t *testing.T) {
	npm := cases()[0]
	c := edgeClient(t)
	resp := get(t, c, edgeURL()+"/npm/"+npm.pkg, "Bearer e2e-host")
	defer func() { _ = resp.Body.Close() }() // Read-only.
	var packument struct {
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	err := decodeJSON(resp, &packument)
	if err != nil {
		t.Fatal(err)
	}
	tarball := packument.Versions[npm.version].Dist.Tarball
	if !strings.HasPrefix(tarball, edgeURL()+"/") {
		t.Fatalf("tarball link %q does not point at the edge %s", tarball, edgeURL())
	}
	dl := get(t, c, tarball, "Bearer e2e-host")
	_ = dl.Body.Close() // Status only.
	if dl.StatusCode != http.StatusOK {
		t.Fatalf("GET %s from the host: status %d", tarball, dl.StatusCode)
	}
}

// TestEngineAdminIsHidden: the engine's own UI, API and metrics are not
// reachable through the edge (ARCH-SEC-3), even with an identity.
func TestEngineAdminIsHidden(t *testing.T) {
	c := edgeClient(t)
	for _, p := range []string{"/", "/ui", "/api/packages", "/_internal/health", "/metrics", "/stats", "/health"} {
		resp := get(t, c, edgeURL()+p, "Bearer e2e-host")
		_ = resp.Body.Close() // Status only.
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s through the edge: status %d, want 404", p, resp.StatusCode)
		}
	}
}
