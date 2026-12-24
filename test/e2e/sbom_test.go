//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// TestBuildSBOM: each build's SBOM lists exactly the versions that build
// fetched (ROADMAP M5), in CycloneDX and in SPDX.
func TestBuildSBOM(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture packages")
	}
	project := fmt.Sprintf("e2e/sbom-%d", time.Now().UnixNano())
	const n = "airlock-fixture-hello"
	fetches := map[string][]string{
		"b1": {"/npm/" + n + "/-/" + n + "-1.0.0.tgz", "/cargo/crates/" + n + "/1.0.0/download"},
		"b2": {"/npm/" + n + "/-/" + n + "-1.1.0.tgz", "/gem/gems/" + n + "-1.1.0.gem"},
	}
	want := map[string][]string{
		"b1": {"pkg:cargo/airlock-fixture-hello@1.0.0", "pkg:npm/airlock-fixture-hello@1.0.0"},
		"b2": {"pkg:gem/airlock-fixture-hello@1.1.0", "pkg:npm/airlock-fixture-hello@1.1.0"},
	}
	for b, paths := range fetches {
		for _, p := range paths {
			if code, body := fetchWith(t, p, project+"~"+b); code != 200 {
				t.Fatalf("%s as %s~%s: %d %q", p, project, b, code, body)
			}
		}
	}
	for b, purls := range want {
		checkBuildSBOM(t, project, b, purls)
	}
}

// checkBuildSBOM: build's SBOMs list exactly purls.
func checkBuildSBOM(t *testing.T, project, b string, purls []string) {
	t.Helper()
	c := cpClient(t)
	ref := project + "~" + b
	waitFor(t, ref+" in the ledger", func() bool {
		r, err := c.GetBuildWithResponse(t.Context(), ref)
		return err == nil && r.JSON200 != nil && r.JSON200.Versions == int64(len(purls))
	})
	cdx := gen.GetBuildSbomParamsFormat("cyclonedx")
	r, err := c.GetBuildSbomWithResponse(t.Context(), ref, &gen.GetBuildSbomParams{Format: &cdx})
	if err != nil || r.StatusCode() != 200 {
		t.Fatalf("%s SBOM: %v %s", ref, err, r.Body)
	}
	var bom struct {
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component struct{ Name, Version string } `json:"component"`
		} `json:"metadata"`
		Components []struct {
			PURL       string `json:"purl"`
			Properties []struct{ Name, Value string }
		} `json:"components"`
	}
	if err := json.Unmarshal(r.Body, &bom); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, comp := range bom.Components {
		got = append(got, comp.PURL)
		if !hasProp(comp.Properties, "airlock:observed", "true") || !hasProp(comp.Properties, "airlock:fetched-at", "") {
			t.Errorf("%s %s: properties %+v", ref, comp.PURL, comp.Properties)
		}
	}
	slices.Sort(got)
	if bom.SpecVersion != "1.6" || bom.Metadata.Component.Name != project || bom.Metadata.Component.Version != b || !slices.Equal(got, purls) {
		t.Errorf("%s CycloneDX %s for %+v: %v, want exactly %v", ref, bom.SpecVersion, bom.Metadata.Component, got, purls)
	}
	spdx := gen.GetBuildSbomParamsFormat("spdx")
	r, err = c.GetBuildSbomWithResponse(t.Context(), ref, &gen.GetBuildSbomParams{Format: &spdx})
	var doc struct {
		SPDXVersion string           `json:"spdxVersion"`
		Packages    []map[string]any `json:"packages"`
	}
	if err != nil || r.StatusCode() != 200 || json.Unmarshal(r.Body, &doc) != nil || doc.SPDXVersion != "SPDX-2.3" || len(doc.Packages) != len(purls)+1 {
		t.Errorf("%s SPDX: %v %d packages %.300s", ref, err, len(doc.Packages), r.Body)
	}
}

// hasProp reports whether props has name, with value unless value is "".
func hasProp(props []struct{ Name, Value string }, name, value string) bool {
	for _, p := range props {
		if p.Name == name && (value == "" || p.Value == value) {
			return true
		}
	}
	return false
}
