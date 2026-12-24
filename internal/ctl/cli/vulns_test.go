package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const finding = `{"id":"fnd_1","advisory":{"id":"GO-2020-0015","summary":"Infinite loop when decoding some inputs in golang.org/x/text","severity":"high","aliases":["CVE-2020-14040"]},
	"summary":"Infinite loop when decoding some inputs in golang.org/x/text","also_known_as":["CVE-2020-14040","GHSA-5rcv-m4m3-hfh7"],"purl":"pkg:golang/golang.org/x/text","version":"v0.0.0-20170915032832-14c0d48ead0c","fixed_in":"v0.3.3","state":"open","first_seen_at":"2026-12-23T12:00:00Z","sources":["dtrack","osv"]}`

func TestVulnsCommands(t *testing.T) {
	t.Parallel()
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/findings":
			if r.URL.Query().Get("project") == "quiet" {
				_, _ = io.WriteString(w, `{"items":[]}`)
				return
			}
			_, _ = io.WriteString(w, `{"items":[`+finding+`]}`)
		default:
			_, _ = io.WriteString(w, `{"advisory":{"id":"GO-2020-0015","summary":"Infinite loop","severity":"high","aliases":["CVE-2020-14040"]},
				"affected":[{"finding":`+finding+`,"users":[{"project":{"id":"prj_1","path":"team-a/api"},"purl":"pkg:golang/golang.org/x/text",
				"version":"v0.0.0-20170915032832-14c0d48ead0c","first_seen":"2026-12-23T12:00:00Z","last_seen":"2026-12-23T12:00:00Z","build_count":3,"last_build":{"id":"bld_1","name":"b3"}}]}]}`)
		}
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	for _, tc := range []struct {
		args        []string
		stdout, req string
	}{
		{
			[]string{"vulns", "--project", "team-a/api", "--severity", "high", "--source", "dtrack"},
			"SEVERITY  ADVISORY      CVE             PACKAGE                       VERSION                             FIXED IN  STATE  SOURCE      SUMMARY\n" +
				"HIGH      GO-2020-0015  CVE-2020-14040  pkg:golang/golang.org/x/text  v0.0.0-20170915032832-14c0d48ead0c  v0.3.3    open   dtrack,osv  Infinite loop when decoding some inputs in golang.org/x/text\n",
			"/v1/findings?project=team-a%2Fapi&severity=high&source=dtrack&limit=100",
		},
		{[]string{"vulns", "--project", "quiet"}, "No findings.\n", "/v1/findings?project=quiet&limit=100"},
		{
			[]string{"vulns", "-o", "csv", "--state", "all"},
			"SEVERITY,ADVISORY,CVE,PACKAGE,VERSION,FIXED IN,STATE,SOURCE,SUMMARY,ALSO KNOWN AS\n" +
				"HIGH,GO-2020-0015,CVE-2020-14040,pkg:golang/golang.org/x/text,v0.0.0-20170915032832-14c0d48ead0c,v0.3.3,open,dtrack osv,Infinite loop when decoding some inputs in golang.org/x/text,CVE-2020-14040 GHSA-5rcv-m4m3-hfh7\n",
			"/v1/findings?state=all&limit=100",
		},
		{
			[]string{"advisory", "affected", "GO-2020-0015"},
			"GO-2020-0015  HIGH  Infinite loop\nAliases  CVE-2020-14040\n\n" +
				"PROJECT     PACKAGE                       VERSION                             FINDING  BUILDS  LAST BUILD\n" +
				"team-a/api  pkg:golang/golang.org/x/text  v0.0.0-20170915032832-14c0d48ead0c  open     3       b3\n",
			"/v1/advisories/GO-2020-0015",
		},
		{
			[]string{"advisory", "affected", "GO-2020-0015", "-o", "csv"},
			"PROJECT,PACKAGE,VERSION,FINDING,BUILDS,LAST BUILD\nteam-a/api,pkg:golang/golang.org/x/text,v0.0.0-20170915032832-14c0d48ead0c,open,3,b3\n",
			"/v1/advisories/GO-2020-0015",
		},
	} {
		seen = nil
		got := airlockctl(t, vars, tc.args...)
		if got.code != 0 || got.stdout != tc.stdout {
			t.Errorf("%v: code %d\nstdout:\n%s\nwant:\n%s\nstderr: %s", tc.args, got.code, got.stdout, tc.stdout, got.stderr)
		}
		if len(seen) != 1 || seen[0] != tc.req {
			t.Errorf("%v: requests %v, want %s", tc.args, seen, tc.req)
		}
	}
	if got := airlockctl(t, vars, "vulns", "-o", "yaml"); got.code == 0 {
		t.Error("vulns -o yaml accepted")
	}
}

func TestFindingsIngest(t *testing.T) {
	t.Parallel()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.String() + " " + r.Header.Get("Content-Type") + " " + string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"source":"trivy","versions":3,"opened":2,"resolved":1}`)
	}))
	t.Cleanup(srv.Close)
	report := filepath.Join(t.TempDir(), "osv.json")
	if err := os.WriteFile(report, []byte(`{"results":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"AIRLOCK_SERVER": srv.URL, "AIRLOCK_TOKEN": testToken}
	if r := airlockctl(t, vars, "findings", "ingest", report, "--source", "trivy"); r.code != 0 || r.stdout != "trivy: 3 versions, 2 findings opened, 1 resolved\n" {
		t.Errorf("ingest: %+v", r)
	}
	if got != `POST /v1/findings:ingest?source=trivy&format=osv application/octet-stream {"results":[]}` {
		t.Errorf("request %s", got)
	}
	if r := airlockctl(t, vars, "findings", "ingest", report); r.code != 2 || !strings.Contains(r.stderr, "--source") {
		t.Errorf("no source: %+v", r)
	}
	if r := airlockctl(t, vars, "findings", "ingest", report, "--source", "x", "--format", "spdx"); r.code != 2 || !strings.Contains(r.stderr, "--format") {
		t.Errorf("bad format: %+v", r)
	}
}
