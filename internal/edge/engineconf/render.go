// Package engineconf renders the engine's configuration from the edge's
// snapshot and applies it with the engine's own CLI (ADR-0015, DESIGN
// §7.4 "Enforcement at the edge"): the denylist from the denied
// decisions, cooldown from the snapshot's cooldown, and the edge's own
// scanner registration, over the operator's base file. Nothing else writes
// the file (ARCH-ENG-5).
package engineconf

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/michaelwinser/airlock/internal/shared/snapshot"
)

// Ecosystems are the package URL types Airlock governs: the engine's names
// for them in denylist entries, cooldown and scanner registrations.
var Ecosystems = []string{"cargo", "gem", "golang", "npm", "pypi"}

// rendered are the top-level keys the edge owns. A base file that sets one
// is refused, so the operator's file and the policy cannot disagree.
var rendered = []string{"cooldown", "denylist", "scanning"}

// Scanner is the edge's registration as the engine's scanner: admission.
type Scanner struct {
	URL        string        // how the engine reaches the admission listener
	Token      string        // sent as a bearer token with every request
	SigningKey string        // the engine's scanning.signing_key
	Timeout    time.Duration // the engine's scanning.timeout
	// FetchBaseURL is how scanners reach the engine for fetch_url (the
	// engine's scanning.fetch_base_url); empty leaves the engine's default.
	FetchBaseURL string
}

// Base reads the operator's base file. An empty path is an empty base.
func Base(path string) (map[string]any, error) {
	base := map[string]any{}
	if path == "" {
		return base, nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the configured path.
	if err != nil {
		return nil, fmt.Errorf("read engine base config: %w", err)
	}
	if err := yaml.Unmarshal(b, &base); err != nil {
		return nil, fmt.Errorf("parse engine base config %s: %w", path, err)
	}
	if base == nil {
		base = map[string]any{}
	}
	var set []string
	for _, k := range rendered {
		if _, ok := base[k]; ok {
			set = append(set, k)
		}
	}
	if len(set) > 0 {
		return nil, fmt.Errorf("engine base config %s sets %s: the edge renders these from policy; remove them", path, strings.Join(set, ", "))
	}
	return base, nil
}

// Rendered is a rendered file and what it holds.
type Rendered struct {
	YAML    []byte
	Denied  int      // denylist entries
	Skipped []string // denied package URLs the engine would not accept
}

// Render renders the engine's file from base, the snapshot (nil for none)
// and the scanner registration.
func Render(base map[string]any, snap *snapshot.Snapshot, sc Scanner) (Rendered, error) {
	doc := make(map[string]any, len(base)+len(rendered))
	for k, v := range base {
		doc[k] = v
	}
	var out Rendered
	denied, skipped := denylist(snap)
	out.Denied, out.Skipped = len(denied), skipped
	doc["denylist"] = map[string]any{"packages": denied}
	doc["cooldown"] = cooldown(snap)
	scanning := map[string]any{
		"enabled":     true,
		"fail_open":   false, // The edge applies the policy's fail mode itself.
		"timeout":     sc.Timeout.String(),
		"signing_key": sc.SigningKey,
		"scanners": []map[string]any{{
			"name": "airlock", "url": sc.URL, "mode": "block", "ecosystems": Ecosystems,
			"headers": map[string]string{"Authorization": "Bearer " + sc.Token},
		}},
	}
	if sc.FetchBaseURL != "" {
		scanning["fetch_base_url"] = sc.FetchBaseURL
	}
	doc["scanning"] = scanning
	b, err := yaml.Marshal(doc)
	if err != nil {
		return Rendered{}, fmt.Errorf("render engine config: %w", err)
	}
	out.YAML = append([]byte("# Written by airlock-edge from policy (ADR-0015). Do not edit: change engine.base_config or the policy.\n"), b...)
	return out, nil
}

type entry struct {
	PURL   string `yaml:"purl"`
	Reason string `yaml:"reason"`
}

func denylist(snap *snapshot.Snapshot) ([]entry, []string) {
	entries := []entry{}
	if snap == nil || snap.Decisions == nil {
		return entries, nil
	}
	var skipped []string
	for _, d := range snap.Decisions.Denied {
		if err := Acceptable(d.PURL); err != nil {
			skipped = append(skipped, d.PURL)
			continue
		}
		entries = append(entries, entry{PURL: d.PURL, Reason: oneLine(d.Reason)})
	}
	return entries, skipped
}

// Acceptable reports whether the engine accepts purl as a denylist entry:
// a versioned package URL of a governed ecosystem, without qualifiers or
// subpath, and for Go a version starting with v. One entry the engine
// refuses would stop every later change from applying, so such an entry
// is left out and reported instead.
func Acceptable(purl string) error {
	typ, rest, ok := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	at := strings.LastIndexByte(rest, '@')
	switch {
	case !strings.HasPrefix(purl, "pkg:") || !ok || !slices.Contains(Ecosystems, typ):
		return errors.New("not a package URL of a governed ecosystem")
	case at <= 0 || at == len(rest)-1:
		return errors.New("no version")
	case strings.ContainsAny(rest, "?#"):
		return errors.New("qualifiers or subpath")
	case typ == "golang" && rest[at+1] != 'v':
		return errors.New(`a Go version without its "v"`)
	}
	return nil
}

// oneLine keeps a reason on one line, as the engine requires.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func cooldown(snap *snapshot.Snapshot) map[string]any {
	eco := map[string]string{}
	if snap != nil && snap.Cooldown != nil {
		for e, d := range snap.Cooldown.Ecosystems {
			if slices.Contains(Ecosystems, e) && d > 0 {
				eco[e] = time.Duration(d).String()
			}
		}
	}
	out := map[string]any{"ecosystems": eco}
	exempt, packages := cooldownExempt(snap)
	if len(exempt) > 0 {
		out["exempt"] = exempt
	}
	if len(packages) > 0 {
		out["packages"] = packages
	}
	return out
}

// cooldownExempt is what leaves cooldown at once (ADR-0017): approved
// versions, and versions whose waivers waive an age rule, as exemptions;
// packages whose waivers do, with no cooldown. The engine never exempts
// a version its denylist names.
func cooldownExempt(snap *snapshot.Snapshot) ([]entry, map[string]string) {
	if snap == nil || len(snap.Exemptions) == 0 {
		return nil, nil
	}
	age := map[string]bool{}
	if snap.Policy != nil {
		for _, r := range snap.Policy.Rules {
			age[r.ID] = r.Age > 0
		}
	}
	var (
		out      []entry
		packages map[string]string
	)
	for _, e := range snap.Exemptions {
		if !e.Approved && !slices.ContainsFunc(e.Waived, func(id string) bool { return age[id] }) {
			continue
		}
		switch {
		case Acceptable(e.PURL) == nil:
			out = append(out, entry{PURL: e.PURL, Reason: oneLine(e.Reason)})
		case !e.Approved && acceptablePackage(e.PURL):
			if packages == nil {
				packages = map[string]string{}
			}
			packages[e.PURL] = "0"
		}
	}
	return out, packages
}

// acceptablePackage reports whether purl is a versionless package URL of
// a governed ecosystem, as the engine's cooldown.packages takes.
func acceptablePackage(purl string) bool {
	typ, rest, ok := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	return strings.HasPrefix(purl, "pkg:") && ok && slices.Contains(Ecosystems, typ) && rest != "" &&
		!strings.ContainsAny(rest, "@?#")
}
