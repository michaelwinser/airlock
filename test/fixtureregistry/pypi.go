package fixtureregistry

import (
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const pep691JSON = "application/vnd.pypi.simple.v1+json"

var pep503Separators = regexp.MustCompile(`[-_.]+`)

// normalizePyPI is the PEP 503 normalized project name.
func normalizePyPI(name string) string {
	return strings.ToLower(pep503Separators.ReplaceAllString(name, "-"))
}

type pypiFile struct {
	filename string
	url      string
	sha256   string
	size     int
	uploaded string
	version  string
}

// buildPyPI serves a pure-Python wheel per version, the simple index (HTML
// by default, PEP 691 JSON on request) and the JSON API that the engine
// reads publish times from.
func buildPyPI(base string, pkgs []Package, now time.Time, out docs) error {
	for _, p := range pkgs {
		norm := normalizePyPI(p.Name)
		var files []pypiFile
		for _, v := range p.sortedVersions() {
			whl, filename, err := wheel(p.Name, v.Version)
			if err != nil {
				return err
			}
			// files.pythonhosted.org's layout, which the engine's download
			// route requires: /packages/{2 hex}/{2 hex}/{60 hex}/{file}. The
			// real host uses a BLAKE2b digest; any stable hex digest works.
			d := sha256Hex(whl)
			path := "/pypi-files/packages/" + d[:2] + "/" + d[2:4] + "/" + d[4:] + "/" + filename
			out.add(path, "application/octet-stream", whl)
			files = append(files, pypiFile{
				filename: filename, url: base + path, sha256: sha256Hex(whl), size: len(whl),
				uploaded: rfc3339(now.Add(-v.Age)), version: v.Version,
			})
		}
		simple, err := pypiSimple(norm, files)
		if err != nil {
			return err
		}
		out["/pypi/simple/"+norm+"/"] = simple
		api, err := pypiJSONAPI(p.Name, files)
		if err != nil {
			return err
		}
		out.add("/pypi/pypi/"+norm+"/json", "application/json", api)
	}
	return nil
}

// wheel builds a py3-none-any wheel with a valid RECORD.
func wheel(name, version string) (body []byte, filename string, err error) {
	dist := strings.ReplaceAll(normalizePyPI(name), "-", "_")
	distInfo := fmt.Sprintf("%s-%s.dist-info", dist, version)
	files := []file{
		{dist + "/__init__.py", fmt.Sprintf("VERSION = %q\n", version)},
		{distInfo + "/METADATA", fmt.Sprintf(
			"Metadata-Version: 2.1\nName: %s\nVersion: %s\nSummary: Airlock fixture package\nLicense: MIT\n", name, version)},
		{distInfo + "/WHEEL", "Wheel-Version: 1.0\nGenerator: airlock-fixtureregistry\nRoot-Is-Purelib: true\nTag: py3-none-any\n"},
	}
	var record strings.Builder
	for _, f := range sortFiles(files) {
		fmt.Fprintf(&record, "%s,%s,%d\n", f.name, recordHash(f.body), len(f.body))
	}
	record.WriteString(distInfo + "/RECORD,,\n")
	files = append(files, file{distInfo + "/RECORD", record.String()})
	body, err = zipBytes(files)
	return body, fmt.Sprintf("%s-%s-py3-none-any.whl", dist, version), err
}

func pypiSimple(norm string, files []pypiFile) (doc, error) {
	var h strings.Builder
	fmt.Fprintf(&h, "<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Links for %s</title></head><body>\n", html.EscapeString(norm))
	jsonFiles := make([]map[string]any, 0, len(files))
	var versions []string
	for _, f := range files {
		fmt.Fprintf(&h, "<a href=\"%s#sha256=%s\">%s</a><br>\n", html.EscapeString(f.url), f.sha256, html.EscapeString(f.filename))
		jsonFiles = append(jsonFiles, map[string]any{
			"filename": f.filename, "url": f.url, "hashes": map[string]string{"sha256": f.sha256},
			"size": f.size, "upload-time": f.uploaded,
		})
		versions = append(versions, f.version)
	}
	h.WriteString("</body></html>\n")
	j, err := json.Marshal(map[string]any{
		"meta": map[string]string{"api-version": "1.1"}, "name": norm, "files": jsonFiles, "versions": versions,
	})
	if err != nil {
		return doc{}, fmt.Errorf("simple json: %w", err)
	}
	return doc{
		contentType: "text/html; charset=utf-8", body: []byte(h.String()),
		alt: &doc{contentType: pep691JSON, body: j},
	}, nil
}

func pypiJSONAPI(name string, files []pypiFile) ([]byte, error) {
	releases := map[string][]map[string]any{}
	var urls []map[string]any
	for i, f := range files {
		entry := map[string]any{
			"filename": f.filename, "url": f.url, "digests": map[string]string{"sha256": f.sha256},
			"size": f.size, "packagetype": "bdist_wheel", "python_version": "py3",
			"upload_time": strings.TrimSuffix(f.uploaded, "Z"), "upload_time_iso_8601": f.uploaded, "yanked": false, // As PyPI: upload_time is UTC without a zone.
		}
		releases[f.version] = append(releases[f.version], entry)
		if i == len(files)-1 {
			urls = append(urls, entry)
		}
	}
	latest := files[len(files)-1].version
	body, err := json.Marshal(map[string]any{
		"info":        map[string]any{"name": name, "version": latest, "summary": "Airlock fixture package", "license": "MIT"},
		"releases":    releases,
		"urls":        urls,
		"last_serial": strconv.Itoa(len(files)),
	})
	if err != nil {
		return nil, fmt.Errorf("json api: %w", err)
	}
	return body, nil
}
