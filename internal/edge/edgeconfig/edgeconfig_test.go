package edgeconfig_test

import (
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/edge/edgeconfig"
	"github.com/michaelwinser/airlock/internal/shared/config"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestDefaultsNeedACertificate(t *testing.T) {
	t.Parallel()
	_, err := edgeconfig.Load("", env(nil))
	if err == nil || !strings.Contains(err.Error(), "tls.cert_file and tls.key_file are required") {
		t.Fatalf("error %v, want the certificate to be required by default", err)
	}
}

func TestLoadFromEnvironment(t *testing.T) {
	t.Parallel()
	c, err := edgeconfig.Load("", env(map[string]string{
		"AIRLOCK_TLS_CERT_FILE": "/c.crt", "AIRLOCK_TLS_KEY_FILE": "/c.key",
		"AIRLOCK_ENGINE_URL": "http://engine:8080", "AIRLOCK_IDENTITY_ALLOW_ANONYMOUS": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Engine.URL != "http://engine:8080" || !c.Identity.AllowAnonymous || c.TLS.CertFile != "/c.crt" {
		t.Errorf("config %+v", c)
	}
	if c.Identity.AllowAnonymous == edgeconfig.Default().Identity.AllowAnonymous {
		t.Errorf("anonymous access must default to off")
	}
}

func TestValidateReportsEverything(t *testing.T) {
	t.Parallel()
	c := edgeconfig.Default()
	c.Listen = "nope"
	c.TLS.Disabled = true
	c.TLS.CertFile = "x"
	c.Engine.URL = "http://engine:8080/sub"
	c.Engine.DialTimeout = 0
	c.RequestLog.Path = ""
	c.HelpURL = "docs"
	c.TrustedProxies = []string{"10.0.0.0/8", "proxy.lan"}
	err := c.Validate()
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{`listen "nope"`, "tls.disabled is set together", "engine.url", "timeouts must be positive", "request_log.path", "help_url", `trusted_proxies: "proxy.lan"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestControlPlane(t *testing.T) {
	t.Parallel()
	base := func() edgeconfig.Config {
		c := edgeconfig.Default()
		c.TLS.Disabled = true
		return c
	}
	for name, tc := range map[string]struct {
		cp    edgeconfig.ControlPlane
		spool int64
		want  string // "" for valid
	}{
		"off":               {edgeconfig.ControlPlane{}, 1 << 30, ""},
		"https":             {edgeconfig.ControlPlane{URL: "https://cp:8444", TokenFile: "/t", SnapshotPublicKeyFile: "/k"}, 1 << 30, ""},
		"loopback http":     {edgeconfig.ControlPlane{URL: "http://127.0.0.1:8444", TokenFile: "/t", SnapshotPublicKeyFile: "/k"}, 1 << 30, ""},
		"plain http":        {edgeconfig.ControlPlane{URL: "http://cp:8444", TokenFile: "/t", SnapshotPublicKeyFile: "/k"}, 1 << 30, "must use https"},
		"path":              {edgeconfig.ControlPlane{URL: "https://cp/v1", TokenFile: "/t", SnapshotPublicKeyFile: "/k"}, 1 << 30, "no path"},
		"credentials":       {edgeconfig.ControlPlane{URL: "https://u:p@cp", TokenFile: "/t", SnapshotPublicKeyFile: "/k"}, 1 << 30, "no path or credentials"},
		"no token":          {edgeconfig.ControlPlane{URL: "https://cp"}, 1 << 30, "token_file is required"},
		"no public key":     {edgeconfig.ControlPlane{URL: "https://cp", TokenFile: "/t"}, 1 << 30, "snapshot_public_key_file is required"},
		"key without url":   {edgeconfig.ControlPlane{SnapshotPublicKeyFile: "/k"}, 1 << 30, "without control_plane.url"},
		"token without url": {edgeconfig.ControlPlane{TokenFile: "/t"}, 1 << 30, "without control_plane.url"},
		"tiny spool":        {edgeconfig.ControlPlane{URL: "https://cp", TokenFile: "/t", SnapshotPublicKeyFile: "/k"}, 10, "spool.max_bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := base()
			c.ControlPlane, c.Spool.MaxBytes = tc.cp, tc.spool
			err := c.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("unexpected error %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}
	c, err := edgeconfig.Load("", env(map[string]string{
		"AIRLOCK_TLS_DISABLED": "true", "AIRLOCK_CONTROL_PLANE_URL": "https://cp:8444",
		"AIRLOCK_CONTROL_PLANE_TOKEN_FILE": "/run/token", "AIRLOCK_ENGINE_ACCESS_LOG": "/data/access.jsonl",
		"AIRLOCK_CONTROL_PLANE_SNAPSHOT_PUBLIC_KEY_FILE": "/k", "AIRLOCK_SNAPSHOT_INTERVAL": "30s",
	}))
	if err != nil || c.ControlPlane.TokenFile != "/run/token" || c.Engine.AccessLog != "/data/access.jsonl" ||
		time.Duration(c.Snapshot.Interval) != 30*time.Second || c.Snapshot.Path != "/var/lib/airlock/snapshot.json" {
		t.Errorf("from environment: %+v (%v)", c.ControlPlane, err)
	}
}

func TestScanners(t *testing.T) {
	t.Parallel()
	base := func(scanners ...edgeconfig.Scanner) edgeconfig.Config {
		c := edgeconfig.Default()
		c.TLS.Disabled = true
		c.ControlPlane = edgeconfig.ControlPlane{URL: "https://cp:8444", TokenFile: "/t", SnapshotPublicKeyFile: "/k"}
		c.Admission.Scanners = scanners
		return c
	}
	ok := edgeconfig.Scanner{Name: "clamav", URL: "http://clamav-adapter:8080/scan", Ecosystems: []string{"npm"}}
	c := base(ok)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.Admission.ScanTimeout(ok); got != 25*time.Second {
		t.Errorf("default scan timeout %s, want admission.timeout less 5s", got)
	}
	if c.FetchBase() != "http://127.0.0.1:8080" {
		t.Errorf("fetch base %q, want engine.url", c.FetchBase())
	}
	for name, sc := range map[string]edgeconfig.Scanner{
		"name":        {Name: "Clam AV", URL: ok.URL},
		"reserved":    {Name: "airlock", URL: ok.URL},
		"url":         {Name: "x", URL: "ftp://x"},
		"credentials": {Name: "x", URL: "http://u:s3cr3t@x/scan"},
		"timeout":     {Name: "x", URL: ok.URL, Timeout: config.Duration(30 * time.Second)},
		"ecosystem":   {Name: "x", URL: ok.URL, Ecosystems: []string{"maven"}},
	} {
		err := base(sc).Validate()
		if err == nil || !strings.Contains(err.Error(), "admission.scanners[0]") || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := base(ok, ok).Validate(); err == nil || !strings.Contains(err.Error(), "used twice") {
		t.Errorf("duplicate: %v", err)
	}
}

func TestProxies(t *testing.T) {
	t.Parallel()
	c := edgeconfig.Default()
	c.TrustedProxies = []string{"172.16.0.0/12", "192.168.1.10", "fd00::1/8"}
	got, err := c.Proxies()
	if err != nil || len(got) != 3 || got[1].String() != "192.168.1.10/32" || got[2].String() != "fd00::/8" {
		t.Errorf("%v %v", got, err)
	}
}
