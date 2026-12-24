package builtin_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/edge/classify"
	"github.com/michaelwinser/airlock/internal/edge/classify/builtin"
)

// TestRegistry checks that each day-one ecosystem is registered under its
// PURL type, by classifying a real artifact path from each.
func TestRegistry(t *testing.T) {
	t.Parallel()
	r := builtin.Registry()
	cases := map[string]string{
		"npm":    "lodash/-/lodash-4.17.21.tgz",
		"pypi":   "packages/aa/bb/cc/six-1.17.0-py2.py3-none-any.whl",
		"golang": "rsc.io/quote/@v/v1.5.2.zip",
		"cargo":  "crates/itoa/1.0.11/download",
		"gem":    "gems/rainbow-3.1.1.gem",
	}
	want := []string{"cargo", "gem", "golang", "npm", "pypi"}
	if diff := cmp.Diff(want, slices.Sorted(maps.Keys(r))); diff != "" {
		t.Errorf("registered ecosystems (-want +got):\n%s", diff)
	}
	for eco, path := range cases {
		if res := r.Classify(eco, path); res.Kind != classify.KindArtifact {
			t.Errorf("%s %q: got %+v, want an artifact", eco, path, res)
		}
	}
}
