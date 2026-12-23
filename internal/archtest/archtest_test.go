package archtest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const m = Module + "/"

func TestCheckRules(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		pkg  Package
		want []string
	}{
		{
			"shared must not import cp",
			Package{m + "internal/shared/obs", []string{m + "internal/cp/ledger"}},
			[]string{"ARCH-LAYOUT-1"},
		},
		{
			"edge must not import cp",
			Package{m + "internal/edge/gateway", []string{m + "internal/cp/policy"}},
			[]string{"ARCH-LAYOUT-2"},
		},
		{
			"cp must not import edge",
			Package{m + "internal/cp/policy", []string{m + "internal/edge/sync"}},
			[]string{"ARCH-LAYOUT-2"},
		},
		{
			"ctl must not import cp",
			Package{m + "internal/ctl", []string{m + "internal/cp/api"}},
			[]string{"ARCH-LAYOUT-3"},
		},
		{
			"edge binary must not import cp",
			Package{m + "cmd/airlock-edge", []string{m + "internal/cp/jobs"}},
			[]string{"ARCH-LAYOUT-2"},
		},
		{
			"nobody imports the engine",
			Package{m + "internal/edge/sync", []string{"github.com/git-pkgs/proxy/internal/config"}},
			[]string{"ARCH-ENG-2"},
		},
		{
			"other module's sub-package is forbidden",
			Package{m + "internal/cp/reports", []string{m + "internal/cp/ledger/store"}},
			[]string{"ARCH-MOD-1"},
		},
		{
			"a module's sub-package cannot reach into another module",
			Package{m + "internal/cp/ledger/store", []string{m + "internal/cp/identity/store"}},
			[]string{"ARCH-MOD-1"},
		},
		// The composition roots construct implementations to inject them
		// (ARCH-MOD-2); a Go root package cannot construct its own
		// sub-package's implementation without an import cycle.
		{"cp binary wires implementations", Package{m + "cmd/airlock-cp", []string{m + "internal/cp/ledger/store"}}, nil},
		{"cp app wires implementations", Package{m + "internal/cp/app", []string{m + "internal/cp/identity/store"}}, nil},
		{"composition roots match by segment", Package{m + "internal/cp/appx", []string{m + "internal/cp/identity/store"}}, []string{"ARCH-MOD-1"}},
		{"own sub-package is fine", Package{m + "internal/cp/ledger", []string{m + "internal/cp/ledger/store"}}, nil},
		{"other module's root is fine", Package{m + "internal/cp/reports", []string{m + "internal/cp/ledger"}}, nil},
		{"shared from anywhere is fine", Package{m + "internal/edge/gateway", []string{m + "internal/shared/obs"}}, nil},
		{"prefix match respects path segments", Package{m + "internal/sharedx", []string{m + "internal/cp/ledger"}}, nil},
		{"git-pkgs libraries are fine", Package{m + "internal/cp/catalog", []string{"github.com/git-pkgs/purl"}}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, v := range Check([]Package{tc.pkg}) {
				got = append(got, v.Rule)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("rules mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestRepository checks the real package graph of this module.
func TestRepository(t *testing.T) {
	t.Parallel()
	pkgs := listPackages(t)
	if len(pkgs) == 0 {
		t.Fatal("go list returned no packages")
	}
	for _, v := range Check(pkgs) {
		t.Error(v)
	}
}

func listPackages(t *testing.T) []Package {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-json", Module+"/...")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	var pkgs []Package
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p Package
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode go list output: %v", err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}
