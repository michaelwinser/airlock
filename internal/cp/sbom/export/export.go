// Package export implements sbom.Service: it reads what a build or project
// fetched from the ledger, adds each version's decision, and encodes the
// result with github.com/git-pkgs/sbom.
package export

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/git-pkgs/purl"
	gsbom "github.com/git-pkgs/sbom"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
	"github.com/michaelwinser/airlock/internal/cp/policy"
	"github.com/michaelwinser/airlock/internal/cp/sbom"
	"github.com/michaelwinser/airlock/internal/shared/clock"
)

// Ledger is what export reads from the ledger.
type Ledger interface {
	Build(ctx context.Context, buildID string) (ledger.BuildUsage, error)
	ProjectComponents(ctx context.Context, projectID string, since, until time.Time) ([]ledger.Component, error)
}

// Decisions is what export reads from the policy module.
type Decisions interface {
	DecisionsByVersions(ctx context.Context, versionIDs []int64) (map[int64]policy.Decision, error)
}

// IDs makes unique IDs, such as ULIDs.
type IDs interface{ New() string }

// Options configure an Exporter. All are required.
type Options struct {
	Ledger    Ledger
	Decisions Decisions
	Clock     clock.Clock
	IDs       IDs
	Tool      string // the creator named in documents, such as "airlock-v0.5.0"
}

// Exporter implements sbom.Service.
type Exporter struct{ opts Options }

var _ sbom.Service = (*Exporter)(nil)

// New returns an Exporter.
func New(opts Options) *Exporter { return &Exporter{opts: opts} }

// Build implements sbom.Service.
func (e *Exporter) Build(ctx context.Context, build sbom.Subject, format string) (sbom.Document, error) {
	if err := checkFormat(format); err != nil {
		return sbom.Document{}, err
	}
	usage, err := e.opts.Ledger.Build(ctx, build.LedgerID)
	if err != nil {
		return sbom.Document{}, fmt.Errorf("read build %s: %w", build.ID, err)
	}
	return e.document(ctx, build, "builds", usage.Components, format)
}

// Project implements sbom.Service.
func (e *Exporter) Project(ctx context.Context, project sbom.Subject, w sbom.Window, format string) (sbom.Document, error) {
	if err := checkFormat(format); err != nil {
		return sbom.Document{}, err
	}
	if w.Until.IsZero() {
		w.Until = e.opts.Clock.Now().UTC()
	}
	if w.Since.IsZero() {
		w.Since = w.Until.Add(-sbom.DefaultWindow)
	}
	if w.Since.After(w.Until) {
		return sbom.Document{}, sbom.ErrWindow
	}
	cs, err := e.opts.Ledger.ProjectComponents(ctx, project.LedgerID, w.Since, w.Until)
	if err != nil {
		return sbom.Document{}, fmt.Errorf("read project %s: %w", project.ID, err)
	}
	return e.document(ctx, project, "projects", cs, format)
}

func checkFormat(format string) error {
	if format != sbom.FormatCycloneDX && format != sbom.FormatSPDX {
		return fmt.Errorf("%w (got %q)", sbom.ErrFormat, format)
	}
	return nil
}

func (e *Exporter) document(ctx context.Context, subject sbom.Subject, kind string, cs []ledger.Component, format string) (sbom.Document, error) {
	ids := make([]int64, len(cs))
	for i, c := range cs {
		ids[i] = c.VersionID
	}
	decisions, err := e.opts.Decisions.DecisionsByVersions(ctx, ids)
	if err != nil {
		return sbom.Document{}, fmt.Errorf("read decisions: %w", err)
	}
	created := e.opts.Clock.Now().UTC().Truncate(time.Second)
	serial := e.opts.IDs.New()
	t := gsbom.TypeCycloneDX
	if format == sbom.FormatSPDX {
		t = gsbom.TypeSPDX
	}
	s := gsbom.New(t)
	s.SpecVersion = "1.6"
	if t == gsbom.TypeSPDX {
		s.SpecVersion = "SPDX-2.3"
	}
	s.Document = gsbom.Document{
		Name:      subject.Name + versionSuffix(subject.Version),
		ID:        "urn:uuid:" + uuidOf(serial),
		Namespace: "urn:airlock:sbom:" + kind + ":" + subject.ID + ":" + serial,
		Created:   created.Format(time.RFC3339),
		Creators:  []gsbom.Creator{{Type: "Tool", Name: e.opts.Tool}},
		Component: gsbom.Component{Type: "application", Name: subject.Name, Version: subject.Version},
	}
	if t == gsbom.TypeSPDX {
		s.Document.ID = "SPDXRef-DOCUMENT"
	}
	notes := make([][]gsbom.Property, len(cs))
	for i, c := range cs {
		props := properties(c, decisions)
		notes[i] = props
		s.AddPackage(gsbom.Package{
			ID: fmt.Sprintf("pkg-%d", c.VersionID), Name: name(c.Package), Version: c.Version, Type: "library",
			ExternalRefs: []gsbom.ExternalRef{{Category: "PACKAGE-MANAGER", Type: "purl", Locator: versioned(c.Package, c.Version)}},
			Properties:   props,
		})
	}
	var b bytes.Buffer
	if t == gsbom.TypeSPDX {
		if err := gsbom.Encode(&b, s, gsbom.FormatSPDXJSON); err != nil {
			return sbom.Document{}, fmt.Errorf("encode SPDX: %w", err)
		}
		body, err := annotate(b.Bytes(), notes, created, e.opts.Tool)
		if err != nil {
			return sbom.Document{}, err
		}
		return sbom.Document{Format: format, ContentType: sbom.ContentTypeSPDX, Body: body, Components: len(cs)}, nil
	}
	if err := gsbom.Encode(&b, s, gsbom.FormatCycloneDXJSON); err != nil {
		return sbom.Document{}, fmt.Errorf("encode CycloneDX: %w", err)
	}
	return sbom.Document{Format: format, ContentType: sbom.ContentTypeCycloneDX, Body: b.Bytes(), Components: len(cs)}, nil
}

func versionSuffix(v string) string {
	if v == "" {
		return ""
	}
	return "~" + v
}

// properties are a component's Airlock annotations (FR-6.3).
func properties(c ledger.Component, decisions map[int64]policy.Decision) []gsbom.Property {
	props := []gsbom.Property{
		{Name: sbom.PropObserved, Value: strconv.FormatBool(c.Observed)},
		{Name: sbom.PropDeclared, Value: strconv.FormatBool(c.Declared)},
		{Name: sbom.PropFirstParty, Value: "false"},
	}
	if c.Observed && !c.FirstAt.IsZero() { // Declared only: never fetched.
		props = append(props, gsbom.Property{Name: sbom.PropFetchedAt, Value: c.FirstAt.UTC().Format(time.RFC3339)})
	}
	d, ok := decisions[c.VersionID]
	if !ok {
		return append(props, gsbom.Property{Name: sbom.PropDecision, Value: "none"})
	}
	props = append(props, gsbom.Property{Name: sbom.PropDecision, Value: d.State}, gsbom.Property{Name: sbom.PropDecisionID, Value: d.ID})
	if d.Shadow != d.State {
		props = append(props, gsbom.Property{Name: sbom.PropMonitor, Value: d.Shadow})
	}
	return props
}

// versioned is a package URL with a version, encoded as the spec says.
func versioned(pkg, version string) string {
	p, err := purl.Parse(pkg)
	if err != nil {
		return pkg + "@" + url.PathEscape(version)
	}
	return p.WithVersion(version).String()
}

// name is a package's name in its ecosystem, from its versionless package
// URL: pkg:npm/%40scope/name is @scope/name.
func name(pkg string) string {
	_, rest, _ := strings.Cut(strings.TrimPrefix(pkg, "pkg:"), "/")
	if n, err := url.PathUnescape(rest); err == nil {
		return n
	}
	return rest
}

// uuidOf formats a ULID's 128 bits as a UUID, for CycloneDX's serial
// number. ULIDs are Crockford base32.
func uuidOf(ulid string) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	n := new(big.Int)
	for _, ch := range strings.ToUpper(ulid) {
		n.Lsh(n, 5)
		n.Or(n, big.NewInt(int64(max(strings.IndexRune(alphabet, ch), 0))))
	}
	var b [16]byte
	n.FillBytes(b[:])
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// annotate adds each package's Airlock annotations to an SPDX document,
// which the encoder does not carry: SPDX 2.3 package annotations, one per
// annotation, "name=value". Package i+1 is component i (0 is the root).
func annotate(doc []byte, notes [][]gsbom.Property, created time.Time, tool string) ([]byte, error) {
	var d map[string]any
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, fmt.Errorf("annotate SPDX: %w", err)
	}
	pkgs, _ := d["packages"].([]any)
	if len(pkgs) != len(notes)+1 {
		return nil, fmt.Errorf("annotate SPDX: %d packages for %d components", len(pkgs), len(notes))
	}
	for i, props := range notes {
		p, _ := pkgs[i+1].(map[string]any)
		as := make([]any, 0, len(props))
		for _, prop := range props {
			as = append(as, map[string]any{
				"annotator": "Tool: " + tool, "annotationDate": created.Format(time.RFC3339),
				"annotationType": "OTHER", "comment": prop.Name + "=" + prop.Value,
			})
		}
		p["annotations"] = as
	}
	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("annotate SPDX: %w", err)
	}
	return append(out, '\n'), nil
}
