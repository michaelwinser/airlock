package classify_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/michaelwinser/airlock/internal/edge/classify"
)

type fixed classify.Result

func (f fixed) Classify(string) classify.Result { return classify.Result(f) }

func TestRegistry(t *testing.T) {
	t.Parallel()
	want := classify.Artifact("npm", "lodash", "4.17.21", "lodash-4.17.21.tgz")
	r := classify.Registry{"npm": fixed(want)}
	if got := r.Classify("npm", "x"); got != want {
		t.Errorf("registered: got %+v, want %+v", got, want)
	}
	if got := r.Classify("maven", "x"); got != classify.Other {
		t.Errorf("unregistered: got %+v, want Other", got)
	}
}

func TestResults(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 513)
	cases := []struct {
		name     string
		got      classify.Result
		want     classify.Result
		wantPURL string
	}{
		{
			"artifact", classify.Artifact("npm", "@types/node", "20.1.0", "node-20.1.0.tgz"),
			classify.Result{Kind: classify.KindArtifact, Package: "pkg:npm/%40types/node", Version: "20.1.0", Filename: "node-20.1.0.tgz"},
			"pkg:npm/%40types/node@20.1.0",
		},
		{
			"metadata", classify.Metadata("cargo", "itoa", ""),
			classify.Result{Kind: classify.KindMetadata, Package: "pkg:cargo/itoa"},
			"pkg:cargo/itoa",
		},
		{
			"metadata version", classify.Metadata("golang", "rsc.io/quote", "v1.5.2"),
			classify.Result{Kind: classify.KindMetadata, Package: "pkg:golang/rsc.io/quote", Version: "v1.5.2"},
			"pkg:golang/rsc.io/quote@v1.5.2",
		},
		{"artifact without version", classify.Artifact("npm", "x", "", "x.tgz"), classify.Other, ""},
		{"empty name", classify.Metadata("npm", "", ""), classify.Other, ""},
		{"long name", classify.Metadata("npm", long, ""), classify.Other, ""},
		{"long version", classify.Metadata("npm", "x", long), classify.Other, ""},
		{"control character", classify.Metadata("npm", "x\n", ""), classify.Other, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.got != tc.want {
				t.Errorf("got %+v, want %+v", tc.got, tc.want)
			}
			if p := tc.got.PURL(); p != tc.wantPURL {
				t.Errorf("PURL() = %q, want %q", p, tc.wantPURL)
			}
		})
	}
}

func TestPackageInvalid(t *testing.T) {
	t.Parallel()
	if _, err := classify.Package("npm", ""); !errors.Is(err, classify.ErrInvalid) {
		t.Errorf("Package(empty) error = %v, want ErrInvalid", err)
	}
}
