package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/shared/config"
)

type sample struct {
	Listen   string          `yaml:"listen"`
	Timeout  config.Duration `yaml:"timeout"`
	Identity struct {
		AllowAnonymous bool `yaml:"allow_anonymous"`
	} `yaml:"identity"`
	Workers int      `yaml:"workers"`
	Proxies []string `yaml:"proxies"`
	Ignored string   `yaml:"-"`
}

func defaults() sample {
	s := sample{Listen: ":8443", Timeout: config.Duration(time.Minute), Workers: 2}
	return s
}

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		file string // empty: no file
		env  map[string]string
		want func(*sample)
	}{
		{name: "defaults only"},
		{name: "empty file", file: "\n"},
		{
			name: "file", file: "listen: ':9000'\ntimeout: 7d\nidentity:\n  allow_anonymous: true\n",
			want: func(s *sample) {
				s.Listen = ":9000"
				s.Timeout = config.Duration(7 * 24 * time.Hour)
				s.Identity.AllowAnonymous = true
			},
		},
		{
			name: "environment beats file", file: "listen: ':9000'\n",
			env: map[string]string{"AIRLOCK_LISTEN": ":7000", "AIRLOCK_IDENTITY_ALLOW_ANONYMOUS": "true", "AIRLOCK_TIMEOUT": "90s", "AIRLOCK_WORKERS": "8"},
			want: func(s *sample) {
				s.Listen = ":7000"
				s.Identity.AllowAnonymous = true
				s.Timeout = config.Duration(90 * time.Second)
				s.Workers = 8
			},
		},
		{
			name: "a list from the environment", file: "proxies: [10.0.0.0/8]\n",
			env:  map[string]string{"AIRLOCK_PROXIES": " 192.168.1.0/24, ,fd00::/8"},
			want: func(s *sample) { s.Proxies = []string{"192.168.1.0/24", "fd00::/8"} },
		},
		{
			name: "an empty list from the environment", file: "proxies: [10.0.0.0/8]\n",
			env:  map[string]string{"AIRLOCK_PROXIES": ""},
			want: func(s *sample) { s.Proxies = []string{} },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := ""
			if tc.file != "" {
				path = write(t, tc.file)
			}
			got := defaults()
			if err := config.Load(path, &got, env(tc.env)); err != nil {
				t.Fatal(err)
			}
			want := defaults()
			if tc.want != nil {
				tc.want(&want)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

func TestLoadErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, file string
		env        map[string]string
		want       []string
	}{
		{name: "unknown key", file: "listn: x\n", want: []string{"field listn not found"}},
		{name: "bad duration", file: "timeout: soon\n", want: []string{`invalid duration "soon"`}},
		{
			name: "every bad variable reported", env: map[string]string{"AIRLOCK_WORKERS": "many", "AIRLOCK_IDENTITY_ALLOW_ANONYMOUS": "yes please"},
			want: []string{`AIRLOCK_WORKERS="many": want an integer`, `AIRLOCK_IDENTITY_ALLOW_ANONYMOUS="yes please": want true or false`},
		},
		{name: "missing file", file: "", env: nil, want: []string{"read config"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "absent.yaml")
			if tc.file != "" {
				path = write(t, tc.file)
			} else if tc.env != nil {
				path = ""
			}
			s := defaults()
			err := config.Load(path, &s, env(tc.env))
			if err == nil {
				t.Fatal("no error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}
