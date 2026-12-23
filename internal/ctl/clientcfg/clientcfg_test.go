package clientcfg_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/ctl/clientcfg"
	"github.com/michaelwinser/airlock/internal/shared/identity"
)

func target(t *testing.T, raw, id string) clientcfg.Target {
	t.Helper()
	u, err := clientcfg.ParseURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	tg := clientcfg.Target{URL: u}
	if id != "" {
		if tg.Identity, err = identity.Parse(id); err != nil {
			t.Fatal(err)
		}
	}
	return tg
}

func TestParseURL(t *testing.T) {
	for _, tc := range []struct{ in, want, err string }{
		{in: "https://airlock.example", want: "https://airlock.example"},
		{in: "https://airlock.example/", want: "https://airlock.example"},
		{in: " https://localhost:8443/ ", want: "https://localhost:8443"},
		{in: "https://airlock.example/base/", want: "https://airlock.example/base"},
		{in: "http://airlock.example", err: "must start with https://"},
		{in: "airlock.example", err: "must start with https://"},
		{in: "https://", err: "no host"},
		{in: "https://:8443", err: "no host"},
		{in: "https://me:x@airlock.example", err: "must not contain credentials"},
		{in: "https://airlock.example/?a=b", err: "plain base URL"},
		{in: "https://airlock.example/#x", err: "plain base URL"},
		{in: "https://[::1", err: "invalid Airlock URL"},
	} {
		u, err := clientcfg.ParseURL(tc.in)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) || !errors.Is(err, clientcfg.ErrInvalidURL) {
				t.Errorf("ParseURL(%q) = %v, %v; want error containing %q", tc.in, u, err, tc.err)
			}
			continue
		}
		if err != nil || u.String() != tc.want {
			t.Errorf("ParseURL(%q) = %v, %v; want %s", tc.in, u, err, tc.want)
		}
	}
}

func TestParseEcosystem(t *testing.T) {
	for in, want := range map[string]clientcfg.Ecosystem{
		"npm": clientcfg.NPM, "PyPI": clientcfg.PyPI, "pip": clientcfg.PyPI, "golang": clientcfg.Go,
		" go ": clientcfg.Go, "cargo": clientcfg.Cargo, "rubygems": clientcfg.Gem, "gem": clientcfg.Gem,
	} {
		if got, err := clientcfg.ParseEcosystem(in); err != nil || got != want {
			t.Errorf("ParseEcosystem(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := clientcfg.ParseEcosystem("maven"); !errors.Is(err, clientcfg.ErrUnknownEcosystem) {
		t.Errorf("ParseEcosystem(maven) error = %v, want ErrUnknownEcosystem", err)
	}
}

func TestCIWithIdentity(t *testing.T) {
	tg := target(t, "https://airlock.example:8443", "acme/payments-api~build-7")
	plan := clientcfg.CI(tg, clientcfg.All, "/run/airlock")

	wantEnv := []clientcfg.Var{
		{"NPM_CONFIG_USERCONFIG", "/run/airlock/npmrc"},
		// "/" in the project is escaped in userinfo; the edge decodes it.
		{"PIP_INDEX_URL", "https://acme%2Fpayments-api~build-7:x@airlock.example:8443/pypi/simple/"},
		{"UV_DEFAULT_INDEX", "https://acme%2Fpayments-api~build-7:x@airlock.example:8443/pypi/simple/"},
		{"GOPROXY", "https://airlock.example:8443/go"},
		{"NETRC", "/run/airlock/netrc"},
		{"CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS", "cargo:token"},
		{"CARGO_REGISTRIES_AIRLOCK_TOKEN", "acme/payments-api~build-7"},
		{"BUNDLE_USER_CONFIG", "/run/airlock/bundle-config"},
	}
	if d := cmp.Diff(wantEnv, plan.Env); d != "" {
		t.Errorf("env (-want +got):\n%s", d)
	}
	wantFiles := []clientcfg.File{
		{Path: "/run/airlock/npmrc", Content: "registry=https://airlock.example:8443/npm/\n" +
			"//airlock.example:8443/npm/:_authToken=acme/payments-api~build-7\n"},
		// The machine includes the port: Go matches host:port.
		{Path: "/run/airlock/netrc", Content: "machine airlock.example:8443 login acme/payments-api~build-7 password x\n"},
		{Path: "/run/airlock/bundle-config", Content: "---\n" +
			"BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"https://airlock.example:8443/gem\"\n" +
			"BUNDLE_HTTPS://AIRLOCK__EXAMPLE:8443/GEM/: \"acme%2Fpayments-api~build-7:x\"\n"},
	}
	if d := cmp.Diff(wantFiles, plan.Files); d != "" {
		t.Errorf("files (-want +got):\n%s", d)
	}
	for _, want := range []string{`replace-with = "airlock"`, `registry = "sparse+https://airlock.example:8443/cargo/"`, `index = "sparse+https://airlock.example:8443/cargo/"`} {
		if !strings.Contains(plan.CargoConfig, want) {
			t.Errorf("cargo config lacks %q:\n%s", want, plan.CargoConfig)
		}
	}
	// GOPROXY must never fall back to fetching directly.
	for _, v := range plan.Env {
		if strings.Contains(v.Value, "direct") {
			t.Errorf("%s = %q allows bypassing the edge", v.Name, v.Value)
		}
	}
}

func TestCIAnonymousHasNoCredentials(t *testing.T) {
	plan := clientcfg.CI(target(t, "https://airlock.example", ""), clientcfg.All, "/d")
	var all strings.Builder
	for _, v := range plan.Env {
		all.WriteString(v.Name + "=" + v.Value + "\n")
	}
	for _, f := range plan.Files {
		all.WriteString(f.Content)
	}
	got := all.String()
	for _, bad := range []string{"_authToken", "@airlock", "NETRC", "TOKEN", "GEM/"} {
		if strings.Contains(got, bad) {
			t.Errorf("anonymous configuration contains %q:\n%s", bad, got)
		}
	}
	for _, want := range []string{"registry=https://airlock.example/npm/", "PIP_INDEX_URL=https://airlock.example/pypi/simple/", "GOPROXY=https://airlock.example/go", "MIRROR__HTTPS://RUBYGEMS__ORG/"} {
		if !strings.Contains(got, want) {
			t.Errorf("anonymous configuration lacks %q:\n%s", want, got)
		}
	}
	if plan.CargoConfig == "" {
		t.Error("anonymous configuration still needs Cargo's source replacement")
	}
}

func TestCIBasePathSubsetAndCA(t *testing.T) {
	tg := target(t, "https://edge.example/airlock/", "p")
	tg.CAFile = "/certs/ca.crt"
	plan := clientcfg.CI(tg, []clientcfg.Ecosystem{clientcfg.Go, clientcfg.Gem}, "/d")
	want := []clientcfg.Var{
		{"GOPROXY", "https://edge.example/airlock/go"},
		{"NETRC", "/d/netrc"},
		{"BUNDLE_USER_CONFIG", "/d/bundle-config"},
		{"SSL_CERT_FILE", "/certs/ca.crt"}, // once, though both use it
	}
	if d := cmp.Diff(want, plan.Env); d != "" {
		t.Errorf("env (-want +got):\n%s", d)
	}
	if plan.CargoConfig != "" {
		t.Error("Cargo configured though not asked for")
	}
}

func TestSetupCoversEveryEcosystem(t *testing.T) {
	tg := target(t, "https://airlock.example", "payments-api~build-1")
	want := map[clientcfg.Ecosystem][]string{
		clientcfg.NPM:   {"registry=https://airlock.example/npm/", "//airlock.example/npm/:_authToken=payments-api~build-1"},
		clientcfg.PyPI:  {"PIP_INDEX_URL='https://payments-api~build-1:x@airlock.example/pypi/simple/'"},
		clientcfg.Go:    {"GOPROXY=https://airlock.example/go\n", "machine airlock.example login payments-api~build-1 password x"},
		clientcfg.Cargo: {`replace-with = "airlock"`, `global-credential-providers = ["cargo:token"]`, "CARGO_REGISTRIES_AIRLOCK_TOKEN='payments-api~build-1'"},
		clientcfg.Gem:   {"mirror.https://rubygems.org https://airlock.example/gem\n", "https://airlock.example/gem/ 'payments-api~build-1:x'"},
	}
	for _, e := range clientcfg.All {
		in := clientcfg.Setup(tg, e)
		var all strings.Builder
		for _, s := range in.Snippets {
			all.WriteString(s.Content)
		}
		for _, w := range want[e] {
			if !strings.Contains(all.String(), w) {
				t.Errorf("setup %s lacks %q:\n%s", e, w, all.String())
			}
		}
	}
}
