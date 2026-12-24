package fixtureregistry

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// DTrackKey is the API key DTrack accepts.
const DTrackKey = "odt_fixture-0123456789abcdef"

// DTrack is a fake Dependency-Track for e2e tests and demos, mounted at
// /dtrack/ (ADR-0018). It answers the parts of the REST API Airlock uses,
// shaped as Dependency-Track 4.14 answers them, to callers with DTrackKey
// in X-Api-Key:
//
//	PUT /dtrack/api/v1/bom                      upload an SBOM to a project version (autoCreate)
//	GET /dtrack/api/v1/project                  project versions, paged (X-Total-Count)
//	GET /dtrack/api/v1/component/project/{uuid} a project version's components, paged
//	GET /dtrack/api/v1/finding/project/{uuid}   its findings, with analyses
//
// Tests set up and inspect it, without a key:
//
//	POST /dtrack/_fixture/vulnerability {vulnId, severity, purl, aliases[], cvss}  a vulnerability of a component
//	POST /dtrack/_fixture/analysis {project, version, purl, vulnId, state, justification, detail}
//	GET  /dtrack/_fixture/uploads                 every upload, oldest first
type DTrack struct {
	mu       sync.Mutex
	projects []*dtProject
	vulns    []dtVuln
	analyses map[string]dtAnalysis // project uuid, purl, vulnId
	uploads  []DTrackUpload
}

// DTrackUpload is an SBOM upload DTrack received.
type DTrackUpload struct {
	Project    string   `json:"project"`
	Version    string   `json:"version"`
	Components []string `json:"components"` // package URLs
}

type dtProject struct {
	UUID       string
	Name       string
	Version    string
	Components []dtComponent
}

type dtComponent struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	PURL string `json:"purl"`
}

type dtVuln struct {
	VulnID   string   `json:"vulnId"`
	Severity string   `json:"severity"`
	PURL     string   `json:"purl"`
	Aliases  []string `json:"aliases"`
	CVSS     float64  `json:"cvss"`
	Title    string   `json:"title"`
}

type dtAnalysis struct {
	Project       string `json:"project"`
	Version       string `json:"version"`
	PURL          string `json:"purl"`
	VulnID        string `json:"vulnId"`
	State         string `json:"state"`
	Justification string `json:"justification"`
	Detail        string `json:"detail"`
}

func (d *DTrack) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/dtrack")
	if strings.HasPrefix(path, "/_fixture/") {
		d.fixture(w, r, strings.TrimPrefix(path, "/_fixture/"))
		return
	}
	if r.Header.Get("X-Api-Key") != DTrackKey {
		http.Error(w, "The API key is invalid", http.StatusUnauthorized)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case r.Method == http.MethodPut && path == "/api/v1/bom":
		d.upload(w, r)
	case r.Method == http.MethodGet && path == "/api/v1/project":
		out := make([]map[string]any, len(d.projects))
		for i, p := range d.projects {
			out[i] = map[string]any{"uuid": p.UUID, "name": p.Name, "version": p.Version, "active": true, "tags": []any{}}
		}
		page(w, r, out)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v1/component/project/"):
		if p := d.project(strings.TrimPrefix(path, "/api/v1/component/project/")); p != nil {
			page(w, r, p.Components)
			return
		}
		http.Error(w, "The project could not be found.", http.StatusNotFound)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v1/finding/project/"):
		if p := d.project(strings.TrimPrefix(path, "/api/v1/finding/project/")); p != nil {
			writeJSON(w, d.findings(p))
			return
		}
		http.Error(w, "The project could not be found.", http.StatusNotFound)
	default:
		http.NotFound(w, r)
	}
}

func (d *DTrack) project(uuid string) *dtProject {
	for _, p := range d.projects {
		if p.UUID == uuid {
			return p
		}
	}
	return nil
}

func (d *DTrack) upload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"projectName"`
		Version    string `json:"projectVersion"`
		AutoCreate bool   `json:"autoCreate"`
		BOM        string `json:"bom"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(&req); err != nil || req.Name == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.BOM)
	var bom struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Name string `json:"name"`
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if err != nil || json.Unmarshal(raw, &bom) != nil || bom.BOMFormat != "CycloneDX" {
		http.Error(w, "The uploaded BOM is invalid", http.StatusBadRequest)
		return
	}
	var p *dtProject
	for _, q := range d.projects {
		if q.Name == req.Name && q.Version == req.Version {
			p = q
		}
	}
	if p == nil {
		if !req.AutoCreate {
			http.Error(w, "The project could not be found.", http.StatusNotFound)
			return
		}
		p = &dtProject{UUID: uuid(), Name: req.Name, Version: req.Version}
		d.projects = append(d.projects, p)
	}
	p.Components = nil
	up := DTrackUpload{Project: req.Name, Version: req.Version, Components: []string{}}
	for _, c := range bom.Components {
		p.Components = append(p.Components, dtComponent{UUID: uuid(), Name: c.Name, PURL: c.PURL})
		if c.PURL != "" {
			up.Components = append(up.Components, c.PURL)
		}
	}
	d.uploads = append(d.uploads, up)
	writeJSON(w, map[string]string{"token": uuid()})
}

func (d *DTrack) findings(p *dtProject) []map[string]any {
	out := []map[string]any{}
	for _, c := range p.Components {
		for _, v := range d.vulns {
			if v.PURL != c.PURL {
				continue
			}
			aliases := []map[string]string{}
			for _, a := range v.Aliases {
				k := "cveId"
				if strings.HasPrefix(a, "GHSA-") {
					k = "ghsaId"
				}
				aliases = append(aliases, map[string]string{k: a})
			}
			analysis := map[string]any{"isSuppressed": false}
			if a, ok := d.analyses[p.UUID+" "+c.PURL+" "+v.VulnID]; ok {
				analysis["state"], analysis["detail"] = a.State, a.Detail
				if a.Justification != "" {
					analysis["justification"] = a.Justification
				}
			}
			out = append(out, map[string]any{
				"component": map[string]any{"uuid": c.UUID, "name": c.Name, "purl": c.PURL, "project": p.UUID},
				"vulnerability": map[string]any{
					"uuid": uuid(), "source": "INTERNAL", "vulnId": v.VulnID, "title": v.Title, "severity": v.Severity,
					"cvssV3BaseScore": v.CVSS, "aliases": aliases,
				},
				"analysis": analysis,
				"matrix":   p.UUID + ":" + c.UUID,
			})
		}
	}
	return out
}

func (d *DTrack) fixture(w http.ResponseWriter, r *http.Request, what string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && what == "uploads":
		writeJSON(w, append([]DTrackUpload{}, d.uploads...))
	case r.Method == http.MethodPost && what == "vulnerability":
		var v dtVuln
		if json.NewDecoder(r.Body).Decode(&v) != nil || v.VulnID == "" || v.PURL == "" {
			http.Error(w, "want {vulnId, severity, purl}", http.StatusBadRequest)
			return
		}
		d.vulns = append(slices.DeleteFunc(d.vulns, func(o dtVuln) bool { return o.VulnID == v.VulnID && o.PURL == v.PURL }), v)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && what == "analysis":
		var a dtAnalysis
		if json.NewDecoder(r.Body).Decode(&a) != nil {
			http.Error(w, "want {project, version, purl, vulnId, state}", http.StatusBadRequest)
			return
		}
		var p *dtProject
		for _, q := range d.projects {
			if q.Name == a.Project && q.Version == a.Version {
				p = q
			}
		}
		if p == nil {
			http.Error(w, "no such project version", http.StatusNotFound)
			return
		}
		if d.analyses == nil {
			d.analyses = map[string]dtAnalysis{}
		}
		d.analyses[p.UUID+" "+a.PURL+" "+a.VulnID] = a
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// page answers one page of items as Dependency-Track pages lists.
func page[T any](w http.ResponseWriter, r *http.Request, items []T) {
	size, err := strconv.Atoi(r.URL.Query().Get("pageSize"))
	if err != nil || size < 1 {
		size = 100
	}
	n, err := strconv.Atoi(r.URL.Query().Get("pageNumber"))
	if err != nil || n < 1 {
		n = 1
	}
	from, to := min((n-1)*size, len(items)), min(n*size, len(items))
	w.Header().Set("X-Total-Count", strconv.Itoa(len(items)))
	writeJSON(w, append([]T{}, items[from:to]...))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
