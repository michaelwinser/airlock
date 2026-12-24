package builds

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestParse(t *testing.T) {
	t.Parallel()
	for file, want := range map[string]Declared{
		"package-lock.json": {Ecosystem: "npm", Components: []Component{
			{PURL: "pkg:npm/%40types/node", Version: "20.1.0", Scope: "runtime"},
			{PURL: "pkg:npm/left-pad", Version: "1.3.0", Scope: "development"},
		}},
		"Cargo.lock":   {Ecosystem: "cargo", Components: []Component{{PURL: "pkg:cargo/serde", Version: "1.0.0", Scope: "runtime"}}},
		"Gemfile.lock": {Ecosystem: "gem", Components: []Component{{PURL: "pkg:gem/rack", Version: "2.2.3", Scope: "runtime"}}},
		// Exact pins only; names normalized as downloads are.
		"requirements.txt": {Ecosystem: "pypi", Skipped: 1, Components: []Component{
			{PURL: "pkg:pypi/requests", Version: "2.19.1", Scope: "runtime"},
			{PURL: "pkg:pypi/zope.interface", Version: "5.0", Scope: "runtime"},
		}},
		// go.mod-only lines are not modules the build downloads.
		"go.sum":       {Ecosystem: "golang", Components: []Component{{PURL: "pkg:golang/golang.org/x/text", Version: "v0.3.7", Scope: "runtime"}}},
		"bom.cdx.json": {Ecosystem: "sbom", Skipped: 2, Components: []Component{{PURL: "pkg:npm/lodash", Version: "4.17.21"}}},
	} {
		b, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Parse(file, b)
		if err != nil {
			t.Errorf("%s: %v", file, err)
			continue
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", file, diff)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()
	b, _ := os.ReadFile(filepath.Join("testdata", "package.json"))
	if _, err := Parse("package.json", b); !errors.Is(err, ErrNotLockfile) || !strings.Contains(err.Error(), "upload its lockfile") {
		t.Errorf("package.json: %v", err)
	}
	if _, err := Parse("notes.md", []byte("hello")); err == nil || !strings.Contains(err.Error(), "not a lockfile or SBOM") {
		t.Errorf("notes.md: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"package-lock.json", "Cargo.lock", "Gemfile.lock", "requirements.txt", "go.sum", "bom.cdx.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(name, b)
	}
	f.Fuzz(func(t *testing.T, name string, body []byte) {
		d, err := Parse(name, body)
		if err != nil {
			return
		}
		if len(d.Components) > MaxComponents {
			t.Fatalf("%d components", len(d.Components))
		}
		for _, c := range d.Components {
			if !strings.HasPrefix(c.PURL, "pkg:") || c.Version == "" || strings.Contains(c.PURL, "@") {
				t.Fatalf("component %+v", c)
			}
		}
	})
}
