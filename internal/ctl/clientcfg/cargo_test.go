package clientcfg_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/michaelwinser/airlock/internal/ctl/clientcfg"
)

const block = "[source.crates-io]\nreplace-with = \"airlock\"\n"

func wrapped(b string) string {
	return clientcfg.CargoBlockBegin + "\n" + b + clientcfg.CargoBlockEnd + "\n"
}

func TestMergeCargoBlock(t *testing.T) {
	for _, tc := range []struct {
		name, existing, block, want string
	}{
		{"empty file", "", block, wrapped(block)},
		{"appends after the user's settings", "[net]\nretry = 3\n", block, "[net]\nretry = 3\n\n" + wrapped(block)},
		{"adds a missing final newline", "[net]\nretry = 3", block, "[net]\nretry = 3\n\n" + wrapped(block)},
		{"replaces an earlier block", "[net]\nretry = 3\n\n" + wrapped("old\n") + "[http]\ntimeout = 5\n", block, "[net]\nretry = 3\n[http]\ntimeout = 5\n\n" + wrapped(block)},
		{"empty block removes it", "[net]\nretry = 3\n\n" + wrapped(block), "", "[net]\nretry = 3\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := clientcfg.MergeCargoBlock(tc.existing, tc.block)
			if err != nil || got != tc.want {
				t.Fatalf("MergeCargoBlock = %q, %v\nwant %q", got, err, tc.want)
			}
			again, err := clientcfg.MergeCargoBlock(got, tc.block)
			if err != nil || again != got {
				t.Errorf("not idempotent: second merge = %q, %v", again, err)
			}
		})
	}
}

func TestMergeCargoBlockRefusesConflicts(t *testing.T) {
	for _, existing := range []string{
		"[source.crates-io]\nreplace-with = \"mirror\"\n",
		"  [ registries.airlock ]  # mine\nindex = \"x\"\n",
		"[source.airlock]\n",
		clientcfg.CargoBlockBegin + "\nno end\n",
		"stray\n" + clientcfg.CargoBlockEnd + "\n",
		wrapped(block) + wrapped(block),
	} {
		if got, err := clientcfg.MergeCargoBlock(existing, block); !errors.Is(err, clientcfg.ErrCargoConflict) {
			t.Errorf("MergeCargoBlock(%q) = %q, %v; want ErrCargoConflict", existing, got, err)
		}
	}
}

func FuzzMergeCargoBlock(f *testing.F) {
	f.Add("", block)
	f.Add("[net]\nretry = 3", block)
	f.Add(wrapped("old\n"), "")
	f.Add("[source.crates-io]\n", block)
	f.Fuzz(func(t *testing.T, existing, b string) {
		if strings.Contains(b, clientcfg.CargoBlockBegin) || strings.Contains(b, clientcfg.CargoBlockEnd) {
			t.Skip("blocks never contain the markers")
		}
		if b != "" && !strings.HasSuffix(b, "\n") {
			b += "\n"
		}
		got, err := clientcfg.MergeCargoBlock(existing, b)
		if err != nil {
			return
		}
		again, err := clientcfg.MergeCargoBlock(got, b)
		if err != nil || again != got {
			t.Fatalf("not idempotent:\nfirst  %q\nsecond %q, %v", got, again, err)
		}
		if b != "" && !strings.Contains(got, wrapped(b)) {
			t.Fatalf("block missing from %q", got)
		}
		removed, err := clientcfg.MergeCargoBlock(got, "")
		if err != nil || strings.Contains(removed, clientcfg.CargoBlockBegin) {
			t.Fatalf("removal left %q, %v", removed, err)
		}
	})
}
