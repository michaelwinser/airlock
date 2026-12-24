package dtrack

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/cp/identity/identitytest"
	"github.com/michaelwinser/airlock/internal/cp/jobs"
	"github.com/michaelwinser/airlock/internal/cp/sbom"
	"github.com/michaelwinser/airlock/internal/cp/vuln"
	"github.com/michaelwinser/airlock/internal/shared/clock/clocktest"
	shared "github.com/michaelwinser/airlock/internal/shared/identity"
	"github.com/michaelwinser/airlock/test/fixtureregistry"
)

type fakeSBOM struct{ purls []string }

func (f fakeSBOM) Build(_ context.Context, b sbom.Subject, _ string) (sbom.Document, error) {
	var comps []string
	for _, p := range f.purls {
		comps = append(comps, `{"type":"library","name":"x","purl":"`+p+`"}`)
	}
	body := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"` + b.Name + `"}},"components":[` + strings.Join(comps, ",") + `]}`
	return sbom.Document{Format: sbom.FormatCycloneDX, Body: []byte(body), Components: len(f.purls)}, nil
}

func (fakeSBOM) Project(context.Context, sbom.Subject, sbom.Window, string) (sbom.Document, error) {
	panic("not used")
}

type fakeIngest struct{ calls []string }

func (f *fakeIngest) Ingest(_ context.Context, actor, source, format string, raw []byte) (vuln.Ingested, error) {
	f.calls = append(f.calls, actor+" "+source+" "+format+" "+string(raw))
	return vuln.Ingested{}, nil
}

// TestUploadAndPull: a finished build's SBOM goes to the project version
// its branch names; a pull reads the Airlock projects' findings back as
// one CycloneDX report, with analyses where the project versions agree.
func TestUploadAndPull(t *testing.T) {
	t.Parallel()
	fake := &fixtureregistry.DTrack{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	ctx := t.Context()
	ids := &identitytest.Fake{Now: time.Unix(0, 0)}
	if _, err := ids.CreateProject(ctx, "admin", "team-a/payments"); err != nil {
		t.Fatal(err)
	}
	main := shared.Identity{Project: "team-a/payments", Build: "1"}
	feat := shared.Identity{Project: "team-a/payments", Build: "2"}
	if _, err := ids.Observe(ctx, []shared.Identity{main, feat}); err != nil {
		t.Fatal(err)
	}
	if err := ids.SetBuildMetadata(ctx, feat, identity.BuildMetadata{Branch: "feature-x"}, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	ing := &fakeIngest{}
	c := New(Options{
		URL: srv.URL + "/dtrack/", APIKey: fixtureregistry.DTrackKey, Identity: ids, Ingest: ing,
		SBOM:  fakeSBOM{purls: []string{"pkg:npm/lodash@4.17.20", "pkg:npm/left-pad@1.3.0"}},
		Clock: clocktest.New(time.Unix(0, 0)), Log: slog.New(slog.DiscardHandler),
	})
	for _, b := range []shared.Identity{main, feat} {
		raw, _ := json.Marshal(uploadPayload{Build: b.String()})
		if err := c.handleUpload(ctx, jobsJob(raw)); err != nil {
			t.Fatal(err)
		}
	}
	var ups []fixtureregistry.DTrackUpload
	get(t, srv.URL+"/dtrack/_fixture/uploads", &ups)
	if len(ups) != 2 || ups[0].Version != "main" || ups[1].Version != "feature-x" || len(ups[0].Components) != 2 {
		t.Fatalf("uploads %+v", ups)
	}

	post(t, srv.URL+"/dtrack/_fixture/vulnerability", `{"vulnId":"CVE-2021-23337","severity":"HIGH","purl":"pkg:npm/lodash@4.17.20","aliases":["GHSA-35jh-r3h4-6jhm"],"cvss":7.2}`)
	post(t, srv.URL+"/dtrack/_fixture/vulnerability", `{"vulnId":"INT-1","severity":"LOW","purl":"pkg:npm/left-pad@1.3.0"}`)
	for _, v := range []string{"main", "feature-x"} {
		post(t, srv.URL+"/dtrack/_fixture/analysis", `{"project":"team-a/payments","version":"`+v+`","purl":"pkg:npm/lodash@4.17.20","vulnId":"CVE-2021-23337","state":"NOT_AFFECTED","detail":"never called"}`)
	}
	post(t, srv.URL+"/dtrack/_fixture/analysis", `{"project":"team-a/payments","version":"main","purl":"pkg:npm/left-pad@1.3.0","vulnId":"INT-1","state":"FALSE_POSITIVE"}`)
	// A project Airlock does not know is not read.
	if err := (&client{base: srv.URL + "/dtrack", key: fixtureregistry.DTrackKey, hc: http.DefaultClient}).upload(ctx, "elsewhere", "1", []byte(`{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/x@1.0.0"}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := c.handlePull(ctx, jobsJob(nil)); err != nil {
		t.Fatal(err)
	}
	if len(ing.calls) != 1 || !strings.HasPrefix(ing.calls[0], "connector:dtrack dtrack cyclonedx ") {
		t.Fatalf("ingest calls %v", ing.calls)
	}
	var got cdxBOM
	if err := json.Unmarshal([]byte(strings.SplitN(ing.calls[0], " ", 4)[3]), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Components) != 2 || len(got.Vulns) != 2 {
		t.Fatalf("report %+v", got)
	}
	cve := got.Vulns[0]
	if cve.ID != "CVE-2021-23337" || cve.Analysis == nil || cve.Analysis.State != "not_affected" || cve.Analysis.Detail != "never called" ||
		len(cve.References) != 1 || cve.References[0].ID != "GHSA-35jh-r3h4-6jhm" || cve.Ratings[0].Severity != "high" {
		t.Errorf("agreed analysis: %+v %+v", cve, cve.Analysis)
	}
	if got.Vulns[1].Analysis != nil {
		t.Errorf("one project version's false positive became the org's: %+v", got.Vulns[1].Analysis)
	}
}

func TestBadKey(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(&fixtureregistry.DTrack{})
	t.Cleanup(srv.Close)
	c := &client{base: srv.URL + "/dtrack", key: "wrong", hc: http.DefaultClient}
	_, err := c.projects(t.Context())
	if err == nil || !strings.Contains(err.Error(), "HTTP 401 (check dtrack.api_key)") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("err %v", err)
	}
}

func TestAgreed(t *testing.T) {
	t.Parallel()
	na, fp, ex := &cdxAnalyze{State: "not_affected"}, &cdxAnalyze{State: "false_positive"}, &cdxAnalyze{State: "exploitable"}
	for _, c := range []struct {
		in   []*cdxAnalyze
		want *cdxAnalyze
	}{
		{[]*cdxAnalyze{na, na}, na},
		{[]*cdxAnalyze{na, nil}, nil},
		{[]*cdxAnalyze{na, fp}, nil},
		{[]*cdxAnalyze{na, ex, nil}, ex},
		{nil, nil},
	} {
		if got := agreed(c.in); got != c.want {
			t.Errorf("agreed(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

// FuzzVDR: whatever Dependency-Track answers, the report is valid JSON.
func FuzzVDR(f *testing.F) {
	f.Add([]byte(`[{"component":{"purl":"pkg:npm/a@1.0.0"},"vulnerability":{"vulnId":"CVE-1","severity":"HIGH","aliases":[{"ghsaId":"GHSA-1"}]},"analysis":{"state":"NOT_AFFECTED"}}]`))
	f.Add([]byte(`[{"component":{},"vulnerability":{}}]`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var fs []finding
		if json.Unmarshal(raw, &fs) != nil {
			return
		}
		out, err := vdr([]pulled{{Project: project{Name: "p"}, Findings: fs, Components: []component{{PURL: "pkg:npm/b@1"}}}})
		if err != nil || !json.Valid(out) {
			t.Fatalf("vdr: %v %s", err, out)
		}
	})
}

func get(t *testing.T, url string, v any) {
	t.Helper()
	resp, err := http.Get(url) //nolint:noctx // A test.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}

func post(t *testing.T, url, body string) {
	t.Helper()
	resp, err := http.Post(url, "application/json", bytes.NewReader([]byte(body))) //nolint:noctx // A test.
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("POST %s: %d %s", url, resp.StatusCode, b)
	}
}

func jobsJob(payload []byte) jobs.Job {
	return jobs.Job{Kind: KindUpload, Payload: payload, Attempt: 1}
}
