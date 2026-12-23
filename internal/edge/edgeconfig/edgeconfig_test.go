package edgeconfig_test

import (
	"strings"
	"testing"

	"github.com/michaelwinser/airlock/internal/edge/edgeconfig"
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
	err := c.Validate()
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{`listen "nope"`, "tls.disabled is set together", "engine.url", "timeouts must be positive", "request_log.path", "help_url"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}
