package vuln_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

func TestLead(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("word ", 50)
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"   \n ", ""},
		{
			"urllib3 before 1.26.17 does not remove the Cookie header during cross-origin redirects. A user may be affected.",
			"urllib3 before 1.26.17 does not remove the Cookie header during cross-origin redirects.",
		},
		{"## Impact\n\nSomething bad.", "Impact"},
		{"First line\nwraps here.\n\nSecond paragraph.", "First line wraps here."},
		{"No full stop at all", "No full stop at all"},
		{long, strings.TrimSpace(long)[:159] + "…"},
	} {
		if got := vuln.Lead(tc.in); got != tc.want {
			t.Errorf("Lead(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func FuzzLead(f *testing.F) {
	f.Add("Some details. More.")
	f.Add("# x\n\ny")
	f.Add("\xff\xfe bad bytes")
	f.Fuzz(func(t *testing.T, in string) {
		got := vuln.Lead(in)
		if !utf8.ValidString(got) || utf8.RuneCountInString(got) > 160 || strings.ContainsAny(got, "\n\r\t") {
			t.Errorf("Lead(%q) = %q", in, got)
		}
	})
}

func TestSummarize(t *testing.T) {
	t.Parallel()
	a, err := vuln.ParseOSV([]byte(`{"id":"PYSEC-2023-192","modified":"2023-10-01T00:00:00Z","details":"urllib3 doesn't treat the Cookie header specially. Users may be affected."}`))
	if err != nil {
		t.Fatal(err)
	}
	if s := a.Summarize(); s.Summary != "urllib3 doesn't treat the Cookie header specially." || !s.Untitled {
		t.Errorf("no summary: %+v", s)
	}
	a.Summary = "Cookie leak"
	if s := a.Summarize(); s.Summary != "Cookie leak" || s.Untitled {
		t.Errorf("summary: %+v", s)
	}
}
