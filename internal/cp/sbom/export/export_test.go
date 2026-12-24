package export

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	gsbom "github.com/git-pkgs/sbom"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/sbom"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
)

var t0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

type fakeLedger struct {
	build  ledger.BuildUsage
	asked  []string
	window [2]time.Time
}

func (f *fakeLedger) Build(_ context.Context, id string) (ledger.BuildUsage, error) {
	f.asked = append(f.asked, "build "+id)
	return f.build, nil
}

func (f *fakeLedger) ProjectComponents(_ context.Context, id string, since, until time.Time) ([]ledger.Component, error) {
	f.asked = append(f.asked, "project "+id)
	f.window = [2]time.Time{since, until}
	return f.build.Components, nil
}

type fakeDecisions map[int64]policy.Decision

func (f fakeDecisions) DecisionsByVersions(_ context.Context, ids []int64) (map[int64]policy.Decision, error) {
	return f, nil
}

type fixedID string

func (f fixedID) New() string { return string(f) }

func exporter() (*Exporter, *fakeLedger) {
	led := &fakeLedger{build: ledger.BuildUsage{Components: []ledger.Component{
		{VersionID: 1, Package: "pkg:npm/%40scope/left-pad", Version: "1.3.0", FirstAt: t0.Add(-time.Minute), Observed: true},
		{VersionID: 2, Package: "pkg:pypi/requests", Version: "2.19.1+local", FirstAt: t0, Observed: true, Declared: true},
		{VersionID: 3, Package: "pkg:golang/golang.org/x/text", Version: "v0.3.7", FirstAt: t0, Declared: true}, // a warm cache served it
	}}}
	return New(Options{
		Ledger: led,
		Decisions: fakeDecisions{
			1: {ID: "d_1", State: "allowed", Shadow: "allowed"},
			2: {ID: "d_2", State: "allowed", Shadow: "denied"},
		},
		Clock: clocktest.New(t0), IDs: fixedID("01ARZ3NDEKTSV4RRFFQ69G5FAV"), Tool: "airlock-test",
	}), led
}

var build = sbom.Subject{ID: "bld_X", Name: "team-a/api", Version: "b1", LedgerID: "L1"}

func TestCycloneDX(t *testing.T) {
	e, led := exporter()
	doc, err := e.Build(t.Context(), build, sbom.FormatCycloneDX)
	if err != nil {
		t.Fatal(err)
	}
	if led.asked[0] != "build L1" || doc.ContentType != sbom.ContentTypeCycloneDX || doc.Components != 3 {
		t.Fatalf("asked %v, %s, %d components", led.asked, doc.ContentType, doc.Components)
	}
	var bom struct {
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Metadata     struct {
			Timestamp string `json:"timestamp"`
			Component struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Name       string `json:"name"`
			Version    string `json:"version"`
			PURL       string `json:"purl"`
			Properties []struct{ Name, Value string }
		} `json:"components"`
	}
	if err := json.Unmarshal(doc.Body, &bom); err != nil {
		t.Fatal(err)
	}
	if bom.SpecVersion != "1.6" || bom.SerialNumber != "urn:uuid:01563e3a-b5d3-d676-4c61-efb99302bd5b" ||
		bom.Metadata.Timestamp != "2026-12-24T12:00:00Z" || bom.Metadata.Component.Name != "team-a/api" || bom.Metadata.Component.Version != "b1" {
		t.Errorf("header: %s %s %s %+v", bom.SpecVersion, bom.SerialNumber, bom.Metadata.Timestamp, bom.Metadata.Component)
	}
	want := map[string]string{
		"@scope/left-pad 1.3.0 pkg:npm/%40scope/left-pad@1.3.0":        "airlock:observed=true airlock:declared=false airlock:first-party=false airlock:fetched-at=2026-12-24T11:59:00Z airlock:decision=allowed airlock:decision-id=d_1",
		"requests 2.19.1+local pkg:pypi/requests@2.19.1%2Blocal":       "airlock:observed=true airlock:declared=true airlock:first-party=false airlock:fetched-at=2026-12-24T12:00:00Z airlock:decision=allowed airlock:decision-id=d_2 airlock:monitor=denied",
		"golang.org/x/text v0.3.7 pkg:golang/golang.org/x/text@v0.3.7": "airlock:observed=false airlock:declared=true airlock:first-party=false airlock:decision=none",
	}
	if len(bom.Components) != len(want) {
		t.Fatalf("%d components", len(bom.Components))
	}
	for _, c := range bom.Components {
		var ps []string
		for _, p := range c.Properties {
			ps = append(ps, p.Name+"="+p.Value)
		}
		key := c.Name + " " + c.Version + " " + c.PURL
		if got := strings.Join(ps, " "); want[key] != got {
			t.Errorf("%s: properties %q, want %q", key, got, want[key])
		}
	}
	// It reads back as what it says.
	back, err := gsbom.Parse(doc.Body)
	if err != nil || back.Type != gsbom.TypeCycloneDX || len(back.Packages) != 3 {
		t.Errorf("parse: %v %+v", err, back)
	}
}

func TestSPDX(t *testing.T) {
	e, led := exporter()
	since, until := t0.AddDate(0, 0, -30), t0
	doc, err := e.Project(t.Context(), sbom.Subject{ID: "prj_X", Name: "team-a/api", LedgerID: "P1"}, sbom.Window{Since: since, Until: until}, sbom.FormatSPDX)
	if err != nil {
		t.Fatal(err)
	}
	if led.asked[0] != "project P1" || led.window != [2]time.Time{since, until} || doc.ContentType != sbom.ContentTypeSPDX {
		t.Fatalf("asked %v %v, %s", led.asked, led.window, doc.ContentType)
	}
	var d struct {
		SPDXVersion       string `json:"spdxVersion"`
		DocumentNamespace string `json:"documentNamespace"`
		Packages          []struct {
			Name         string `json:"name"`
			ExternalRefs []struct {
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
			Annotations []struct {
				AnnotationType string `json:"annotationType"`
				Comment        string `json:"comment"`
			} `json:"annotations"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(doc.Body, &d); err != nil {
		t.Fatal(err)
	}
	if d.SPDXVersion != "SPDX-2.3" || d.DocumentNamespace != "urn:airlock:sbom:projects:prj_X:01ARZ3NDEKTSV4RRFFQ69G5FAV" || len(d.Packages) != 4 {
		t.Fatalf("header: %s %s, %d packages", d.SPDXVersion, d.DocumentNamespace, len(d.Packages))
	}
	p := d.Packages[2]
	var notes []string
	for _, a := range p.Annotations {
		if a.AnnotationType != "OTHER" {
			t.Errorf("annotation type %s", a.AnnotationType)
		}
		notes = append(notes, a.Comment)
	}
	if p.Name != "requests" || len(p.ExternalRefs) == 0 || p.ExternalRefs[0].Locator != "pkg:pypi/requests@2.19.1%2Blocal" ||
		!strings.Contains(strings.Join(notes, " "), "airlock:monitor=denied") {
		t.Errorf("package %+v", p)
	}
	if back, err := gsbom.Parse(doc.Body); err != nil || back.Type != gsbom.TypeSPDX || len(back.Packages) < 3 {
		t.Errorf("parse: %v", err)
	}
}

func TestFormat(t *testing.T) {
	e, _ := exporter()
	if _, err := e.Build(t.Context(), build, "xml"); !errors.Is(err, sbom.ErrFormat) {
		t.Errorf("format xml: %v", err)
	}
}

func TestDefaultWindow(t *testing.T) {
	e, led := exporter()
	project := sbom.Subject{ID: "prj_X", Name: "p", LedgerID: "P1"}
	if _, err := e.Project(t.Context(), project, sbom.Window{}, sbom.FormatCycloneDX); err != nil {
		t.Fatal(err)
	}
	if led.window != [2]time.Time{t0.AddDate(0, 0, -30), t0} {
		t.Errorf("window %v, want the 30 days to now", led.window)
	}
	if _, err := e.Project(t.Context(), project, sbom.Window{Since: t0, Until: t0.AddDate(0, 0, -1)}, sbom.FormatCycloneDX); !errors.Is(err, sbom.ErrWindow) {
		t.Errorf("backwards window: %v", err)
	}
}
