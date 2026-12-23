package clientcfg

import (
	"errors"
	"fmt"
	"strings"
)

// Markers around the block airlockctl owns in Cargo's config.toml.
const (
	CargoBlockBegin = "# BEGIN airlock: written by `airlockctl ci env`; rerunning replaces this block"
	CargoBlockEnd   = "# END airlock"
)

// ErrCargoConflict means config.toml already configures, outside
// airlockctl's block, a table the block would define. TOML forbids defining
// a table twice, so Cargo would refuse the file.
var ErrCargoConflict = errors.New("cargo config conflict")

// cargoTables are the tables CargoConfig defines.
var cargoTables = []string{"[source.crates-io]", "[source.airlock]", "[registries.airlock]"}

// MergeCargoBlock returns existing (the contents of a config.toml, possibly
// empty) with block between the markers: replacing an earlier block, or
// appended. An empty block removes an earlier one.
func MergeCargoBlock(existing, block string) (string, error) {
	outside, err := stripBlock(existing)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(outside, "\n") {
		l := strings.ReplaceAll(strings.TrimSpace(line), " ", "")
		for _, table := range cargoTables {
			if l == table || strings.HasPrefix(l, table+"#") {
				return "", fmt.Errorf("%w: %s is already defined; remove it, or configure Cargo by hand (airlockctl setup cargo)", ErrCargoConflict, table)
			}
		}
	}
	// Trailing blank lines are normalised so merging is idempotent.
	outside = strings.TrimRight(outside, "\n")
	if outside != "" {
		outside += "\n"
	}
	if block == "" {
		return outside, nil
	}
	if outside != "" {
		outside += "\n"
	}
	return outside + CargoBlockBegin + "\n" + block + CargoBlockEnd + "\n", nil
}

// stripBlock removes the marked block and the blank line before it.
func stripBlock(s string) (string, error) {
	begin := strings.Index(s, CargoBlockBegin)
	if begin < 0 {
		if strings.Contains(s, CargoBlockEnd) {
			return "", fmt.Errorf("%w: %q without its begin marker; fix config.toml by hand", ErrCargoConflict, CargoBlockEnd)
		}
		return s, nil
	}
	rel := strings.Index(s[begin:], CargoBlockEnd)
	if rel < 0 {
		return "", fmt.Errorf("%w: airlock block has no end marker %q; fix config.toml by hand", ErrCargoConflict, CargoBlockEnd)
	}
	end := begin + rel + len(CargoBlockEnd)
	if end < len(s) && s[end] == '\n' {
		end++
	}
	before := strings.TrimRight(s[:begin], "\n")
	if before != "" {
		before += "\n"
	}
	rest := before + s[end:]
	if strings.Contains(rest, CargoBlockBegin) || strings.Contains(rest, CargoBlockEnd) {
		return "", fmt.Errorf("%w: more than one airlock block, or a stray marker; fix config.toml by hand", ErrCargoConflict)
	}
	return rest, nil
}
