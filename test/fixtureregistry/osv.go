package fixtureregistry

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// OSV serves a fixture of OSV's data export, under /osv/: per ecosystem,
// all.zip, modified_id.csv (newest first) and <ID>.json. It starts with
// one advisory per day-one ecosystem, each affecting the default
// catalog's 1.0.0 (fixed in 1.1.0).
//
// POST /osv/-/advisories with an OSV record publishes it, or a new version
// of it, stamped modified now. Tests use it to add, change and withdraw
// advisories.
type OSV struct {
	now func() time.Time
	mu  sync.Mutex
	// ecosystem -> id -> record
	records map[string]map[string]osvRecord
}

type osvRecord struct {
	modified time.Time
	body     []byte
}

// osvEcosystems maps the catalog's ecosystems to OSV's names.
var osvEcosystems = map[string]string{NPM: "npm", PyPI: "PyPI", Golang: "Go", Cargo: "crates.io", Gem: "RubyGems"}

// NewOSV returns the fixture export, its seed advisories modified a day
// before now().
func NewOSV(now func() time.Time) (*OSV, error) {
	o := &OSV{now: now, records: map[string]map[string]osvRecord{}}
	seeded := now().Add(-day).UTC()
	for _, p := range DefaultCatalog().Packages {
		if p.Unseeded {
			continue
		}
		eco := osvEcosystems[p.Ecosystem]
		fixed := strings.TrimPrefix(p.Versions[1].Version, "v")
		rec := map[string]any{
			"id":                "AIRLOCK-FIXTURE-" + strings.ToUpper(strings.ReplaceAll(eco, ".", "-")) + "-1",
			"modified":          seeded.Format(time.RFC3339Nano),
			"published":         seeded.Format(time.RFC3339Nano),
			"summary":           "Fixture vulnerability in " + p.Name + " before " + fixed,
			"aliases":           []string{"CVE-2026-0000"},
			"database_specific": map[string]any{"severity": "HIGH"},
			"affected": []any{map[string]any{
				"package": map[string]any{"ecosystem": eco, "name": p.Name},
				"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": fixed}}}},
			}},
		}
		body, err := json.Marshal(rec)
		if err != nil {
			return nil, fmt.Errorf("osv fixture: %w", err)
		}
		if _, err := o.publish(body, seeded); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// ServeHTTP implements http.Handler.
func (o *OSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/osv/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rest == "-/advisories" && r.Method == http.MethodPost {
		o.post(w, r)
		return
	}
	eco, file, ok := strings.Cut(rest, "/")
	if !ok || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	recs := o.records[eco]
	switch {
	case file == "all.zip":
		o.serveZip(w, recs)
	case file == "modified_id.csv":
		ids := sortedIDs(recs)
		slices.SortFunc(ids, func(a, b string) int { return recs[b].modified.Compare(recs[a].modified) })
		for _, id := range ids {
			_, _ = fmt.Fprintf(w, "%s,%s\n", recs[id].modified.Format(time.RFC3339Nano), id)
		}
	case strings.HasSuffix(file, ".json"):
		rec, ok := recs[strings.TrimSuffix(file, ".json")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(rec.body)
	default:
		http.NotFound(w, r)
	}
}

func (o *OSV) serveZip(w http.ResponseWriter, recs map[string]osvRecord) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, id := range sortedIDs(recs) {
		f, err := zw.Create(id + ".json")
		if err == nil {
			_, err = f.Write(recs[id].body)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if err := zw.Close(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	_, _ = w.Write(buf.Bytes())
}

func (o *OSV) post(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	o.mu.Lock()
	out, err := o.publish(body, o.now().UTC())
	o.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// publish stores rec under each ecosystem it affects, stamped modified at
// (moved on a millisecond past any earlier version, so each version is
// newer), and returns the stored record. The caller holds o.mu, or is
// NewOSV.
func (o *OSV) publish(body []byte, at time.Time) ([]byte, error) {
	var rec map[string]any
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, fmt.Errorf("osv fixture: %w", err)
	}
	id, _ := rec["id"].(string)
	if id == "" || strings.ContainsAny(id, "/\\") {
		return nil, fmt.Errorf("osv fixture: bad id %q", id)
	}
	var ecos []string
	affected, _ := rec["affected"].([]any)
	for _, a := range affected {
		entry, _ := a.(map[string]any)
		pkg, _ := entry["package"].(map[string]any)
		if eco, _ := pkg["ecosystem"].(string); eco != "" && !slices.Contains(ecos, eco) {
			ecos = append(ecos, eco)
		}
	}
	if len(ecos) == 0 {
		return nil, fmt.Errorf("osv fixture: %s affects no ecosystem", id)
	}
	for _, recs := range o.records {
		if old, ok := recs[id]; ok && !at.After(old.modified) {
			at = old.modified.Add(time.Millisecond)
		}
	}
	rec["modified"] = at.Format(time.RFC3339Nano)
	out, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("osv fixture: %w", err)
	}
	for _, eco := range ecos {
		if o.records[eco] == nil {
			o.records[eco] = map[string]osvRecord{}
		}
		o.records[eco][id] = osvRecord{modified: at, body: out}
	}
	return out, nil
}

func sortedIDs(recs map[string]osvRecord) []string {
	ids := make([]string, 0, len(recs))
	for id := range recs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
