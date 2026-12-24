package vuln_test

import (
	"fmt"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

func advisory(t *testing.T, eco, name, affected string) vuln.Advisory {
	t.Helper()
	a, err := vuln.ParseOSV(fmt.Appendf(nil, `{"id":"T-1","modified":"2026-12-20T00:00:00Z","affected":[{"package":{"ecosystem":%q,"name":%q},%s}]}`, eco, name, affected))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAffects(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		eco, pkg, affected, purl string
		yes, no                  []string
	}{
		"npm fixed": {
			"npm", "left-pad", `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]`, "pkg:npm/left-pad",
			[]string{"0.0.1", "1.2.2", "1.2.3-beta.1"},
			[]string{"1.2.3", "1.3.0", "10.0.0"},
		},
		"two intervals, unsorted": {
			"npm", "x", `"ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"1.1.0"},{"fixed":"2.1.0"},{"introduced":"1.0.0"}]}]`, "pkg:npm/x",
			[]string{"1.0.0", "1.0.9", "2.0.0", "2.0.5"},
			[]string{"0.9.0", "1.1.0", "1.5.0", "2.1.0"},
		},
		"last_affected": {
			"crates.io", "itoa", `"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"last_affected":"1.0.5"}]}]`, "pkg:cargo/itoa",
			[]string{"1.0.0", "1.0.5"},
			[]string{"0.4.8", "1.0.6"},
		},
		"listed versions only": {
			"RubyGems", "rainbow", `"versions":["3.1.1"]`, "pkg:gem/rainbow",
			[]string{"3.1.1"},
			[]string{"3.1.0", "3.1.2"},
		},
		"gem prerelease": {
			"RubyGems", "rack", `"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]`, "pkg:gem/rack",
			[]string{"1.9.9", "2.0.0.pre"},
			[]string{"2.0.0", "2.0.1"},
		},
		"pypi pep 440 and name": {
			"PyPI", "Django", `"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"4.0"},{"fixed":"4.2.1"}]}]`, "pkg:pypi/django",
			[]string{"4.0", "4.0.0", "4.2.1rc1", "4.2"},
			[]string{"3.2.25", "4.2.1", "5.0"},
		},
		// GO-2020-0015 against the pseudo-version rsc.io/quote v1.5.2 pulls in.
		"go pseudo-version": {
			"Go", "golang.org/x/text", `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.3.3"}]}]`, "pkg:golang/golang.org/x/text",
			[]string{"v0.0.0-20170915032832-14c0d48ead0c", "v0.3.2"},
			[]string{"v0.3.3", "v0.14.0"},
		},
		"git ranges are not used": {
			"npm", "y", `"ranges":[{"type":"GIT","repo":"https://x","events":[{"introduced":"0"}]}]`, "pkg:npm/y",
			nil,
			[]string{"1.0.0"},
		},
	} {
		a := advisory(t, tc.eco, tc.pkg, tc.affected)
		for _, v := range tc.yes {
			if !a.Affects(tc.purl, v) {
				t.Errorf("%s: %s should be affected", name, v)
			}
		}
		for _, v := range tc.no {
			if a.Affects(tc.purl, v) {
				t.Errorf("%s: %s should not be affected", name, v)
			}
		}
	}
}

func TestAffectsOnlyItsPackage(t *testing.T) {
	t.Parallel()
	a := advisory(t, "npm", "left-pad", `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]`)
	if a.Affects("pkg:npm/right-pad", "1.0.0") || a.Affects("pkg:cargo/left-pad", "1.0.0") || !a.Affects("pkg:npm/left-pad", "1.0.0") {
		t.Error("matched the wrong package")
	}
	w, err := vuln.ParseOSV([]byte(`{"id":"T-2","modified":"2026-12-20T00:00:00Z","withdrawn":"2026-12-21T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`))
	if err != nil || w.Affects("pkg:npm/left-pad", "1.0.0") {
		t.Errorf("a withdrawn advisory affects: %v", err)
	}
}

func TestFixedIn(t *testing.T) {
	t.Parallel()
	a := advisory(t, "npm", "x", `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"},{"introduced":"2.0.0"},{"fixed":"2.3.1"}]}]`)
	for v, want := range map[string]string{"1.0.0": "1.1.0", "2.1.0": "2.3.1", "3.0.0": ""} {
		if got := a.FixedIn("pkg:npm/x", v); got != want {
			t.Errorf("FixedIn(%s) = %q, want %q", v, got, want)
		}
	}
	g := advisory(t, "Go", "golang.org/x/text", `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.3.3"}]}]`)
	if got := g.FixedIn("pkg:golang/golang.org/x/text", "v0.0.0-20170915032832-14c0d48ead0c"); got != "v0.3.3" {
		t.Errorf("Go FixedIn = %q", got)
	}
}
