package vuln_test

import (
	"errors"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/vuln"
)

func TestVEXCovers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		pkg, versions, version string
		want                   bool
	}{
		{"pkg:npm/a", "", "1.0.0", true},
		{"pkg:npm/a", "1.0.0", "1.0.0", true},
		{"pkg:npm/a", "1.0.0", "1.0.1", false},
		{"pkg:npm/a", "vers:npm/>=1.0.0|<2.0.0", "1.5.0", true},
		{"pkg:npm/a", "vers:npm/>=1.0.0|<2.0.0", "2.0.0", false},
		{"pkg:golang/golang.org/x/text", "vers:golang/<0.3.3", "v0.3.0", true},
		{"pkg:golang/golang.org/x/text", "vers:golang/<0.3.3", "v0.3.3", false},
	} {
		s := vuln.VEX{Package: c.pkg, Versions: c.versions}
		if got := s.Covers(c.version); got != c.want {
			t.Errorf("%s %q covers %s: %v", c.pkg, c.versions, c.version, got)
		}
	}
}

func TestEffectiveVEX(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	newest := vuln.VEX{ID: "vex_2", Advisory: "CVE-1", Package: "pkg:npm/a", Status: vuln.VEXAffected, CreatedAt: t0.Add(time.Hour)}
	older := vuln.VEX{ID: "vex_1", Advisory: "GHSA-1", Package: "pkg:npm/a", Status: vuln.VEXNotAffected, CreatedAt: t0}
	revoked := vuln.VEX{ID: "vex_3", Advisory: "GHSA-1", Package: "pkg:npm/a", Status: vuln.VEXFixed, RevokedAt: t0}
	statements := []vuln.VEX{revoked, newest, older}
	if s, ok := vuln.EffectiveVEX(statements, []string{"GHSA-1", "CVE-1"}, "pkg:npm/a", "1.0.0"); !ok || s.ID != "vex_2" {
		t.Errorf("by any ID, newest first: %+v %v", s, ok)
	}
	if s, ok := vuln.EffectiveVEX(statements, []string{"GHSA-1"}, "pkg:npm/a", "1.0.0"); !ok || s.ID != "vex_1" {
		t.Errorf("not revoked: %+v %v", s, ok)
	}
	if _, ok := vuln.EffectiveVEX(statements, []string{"GHSA-1"}, "pkg:npm/b", "1.0.0"); ok {
		t.Error("another package's statement applied")
	}
}

func TestVEXCheck(t *testing.T) {
	t.Parallel()
	ok := vuln.VEX{Advisory: "CVE-1", Package: "pkg:npm/a", Status: vuln.VEXNotAffected, Justification: "code_not_reachable", Author: "alice"}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*vuln.VEX){
		"no reason": func(s *vuln.VEX) { s.Justification = "" },
		"status":    func(s *vuln.VEX) { s.Status = "maybe" },
		"advisory":  func(s *vuln.VEX) { s.Advisory = "CVE 1" },
		"author":    func(s *vuln.VEX) { s.Author = " " },
		"bad range": func(s *vuln.VEX) { s.Versions = "vers:npm" },
		"scheme":    func(s *vuln.VEX) { s.Versions = "vers:pypi/<2.0" },
	} {
		s := ok
		mod(&s)
		if err := s.Check(); !errors.Is(err, vuln.ErrInvalidVEX) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
