//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	gen "github.com/michaelwinser/airlock/api"
)

// TestExportMatchesAPI is M9a's exit criterion: an export's row counts
// match the API. A project fetches two versions; its usage export has the
// rows /v1/projects/{p}/usage lists, and its events export one row per
// fetch the ledger recorded. The download links need no token, and an
// altered one is refused.
func TestExportMatchesAPI(t *testing.T) {
	if mode() != "fixtures" {
		t.Skip("uses the fixture packages")
	}
	project := fmt.Sprintf("e2e/export-%d", time.Now().UnixNano())
	const n = "airlock-fixture-hello"
	for i, v := range []string{"1.0.0", "1.1.0"} {
		if code, body := fetchWith(t, "/npm/"+n+"/-/"+n+"-"+v+".tgz", fmt.Sprintf("%s~b%d", project, i)); code != 200 {
			t.Fatalf("fetch %s: %d %q", v, code, body)
		}
	}
	c := cpClient(t)
	var usage []gen.Usage
	waitFor(t, "the project's usage", func() bool {
		resp, err := c.ListProjectUsageWithResponse(t.Context(), project, &gen.ListProjectUsageParams{})
		if err != nil || resp.JSON200 == nil {
			return false
		}
		usage = resp.JSON200.Items
		return len(usage) == 2
	})
	f := exportFile(t, c, gen.ExportCreate{Dataset: gen.ExportCreateDatasetUsage, Project: &project})
	body := download(t, f)
	if f.Rows != int64(len(usage)) || strings.Count(body, "\n") != len(usage)+1 {
		t.Errorf("usage export: %d rows, %d lines; the API lists %d\n%s", f.Rows, strings.Count(body, "\n"), len(usage), body)
	}
	for _, u := range usage {
		if !strings.Contains(body, project+","+u.Purl+",npm,"+u.Version+",") {
			t.Errorf("usage export lacks %s@%s:\n%s", u.Purl, u.Version, body)
		}
	}
	events, _ := strconv.Atoi(psql(t, "SELECT count(*) FROM ledger.usage_events WHERE identity LIKE '"+project+"~%'"))
	jsonl := gen.ExportCreateFormatJsonl
	f = exportFile(t, c, gen.ExportCreate{Dataset: gen.ExportCreateDatasetEvents, Project: &project, Format: &jsonl})
	if body := download(t, f); events == 0 || f.Rows != int64(events) || strings.Count(body, "\n") != events {
		t.Errorf("events export: %d rows; the ledger holds %d\n%s", f.Rows, events, body)
	}
	checkDecisionsExport(t, c, project, usage)
	resp := get(t, edgeClient(t), cpURL()+f.Url+"x", "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("an altered link: HTTP %d, want 403", resp.StatusCode)
	}
}

// checkDecisionsExport: one row per version the project used, each as
// the decision API has it.
func checkDecisionsExport(t *testing.T, c *gen.ClientWithResponses, project string, usage []gen.Usage) {
	t.Helper()
	f := exportFile(t, c, gen.ExportCreate{Dataset: gen.ExportCreateDatasetDecisions, Project: &project})
	body := download(t, f)
	if f.Rows != int64(len(usage)) {
		t.Errorf("decisions export: %d rows for the project's %d versions\n%s", f.Rows, len(usage), body)
	}
	for _, u := range usage {
		d, err := c.GetPackageDecisionWithResponse(t.Context(), u.Purl+"@"+u.Version)
		if err != nil || d.JSON200 == nil {
			t.Fatalf("decision %s@%s: %v", u.Purl, u.Version, err)
		}
		if row := d.JSON200.Decision.Id + "," + u.Purl + ",npm," + u.Version + "," + string(d.JSON200.Decision.State) + ","; !strings.Contains(body, row) {
			t.Errorf("decisions export lacks %q:\n%s", row, body)
		}
	}
}

// exportFile creates an export, waits until it is done, and returns its
// one file.
func exportFile(t *testing.T, c *gen.ClientWithResponses, req gen.ExportCreate) gen.ExportFile {
	t.Helper()
	created, err := c.CreateExportWithResponse(t.Context(), req)
	if err != nil || created.JSON202 == nil {
		t.Fatalf("create export: %v %s", err, created.Body)
	}
	var e *gen.Export
	waitFor(t, "export "+created.JSON202.Id, func() bool {
		resp, err := c.GetExportWithResponse(t.Context(), created.JSON202.Id)
		if err != nil || resp.JSON200 == nil {
			return false
		}
		e = resp.JSON200
		return e.State == gen.ExportStateDone || e.State == gen.ExportStateFailed
	})
	if e.State != gen.ExportStateDone || len(e.Files) != 1 {
		t.Fatalf("export %+v", e)
	}
	return e.Files[0]
}

// download fetches a file through its link, with no token, and checks it.
func download(t *testing.T, f gen.ExportFile) string {
	t.Helper()
	resp := get(t, edgeClient(t), cpURL()+f.Url, "")
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	sum := sha256.Sum256(b)
	if err != nil || resp.StatusCode != http.StatusOK || hex.EncodeToString(sum[:]) != f.Sha256 || int64(len(b)) != f.Bytes {
		t.Fatalf("download %s: HTTP %d, %d bytes, %v", f.Name, resp.StatusCode, len(b), err)
	}
	return string(b)
}
