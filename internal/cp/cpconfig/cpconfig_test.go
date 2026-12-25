package cpconfig_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/cpconfig"
)

const token = "0123456789abcdef0123456789abcdef"

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestLoad(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "cp.yaml")
	if err := os.WriteFile(path, []byte("listen: \":9000\"\ntls: {disabled: true}\ndatabase: {max_conns: 8}\nledger: {hot: 90d, daily: 730d}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := cpconfig.Load(path, env(map[string]string{
		"AIRLOCK_DATABASE_URL": "postgres://u:p@db/airlock", "AIRLOCK_AUTH_ADMIN_TOKEN": token,
		"AIRLOCK_SNAPSHOT_SIGNING_KEY_FILE": "/k.pem", "AIRLOCK_STORAGE_URL": "file:///var/lib/airlock/storage",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":9000" || !c.TLS.Disabled || c.Database.MaxConns != 8 ||
		c.Database.URL.Reveal() != "postgres://u:p@db/airlock" || !c.Auth.AdminToken.Equal(token) ||
		time.Duration(c.Ledger.Hot) != 90*24*time.Hour || time.Duration(c.Ledger.Daily) != 730*24*time.Hour || c.Ledger.Summary != 0 {
		t.Errorf("loaded %+v", c)
	}
}

func TestVulnEcosystems(t *testing.T) {
	t.Parallel()
	c := cpconfig.Default()
	if len(c.Vuln.Ecosystems) != 5 || !c.Vuln.Enabled {
		t.Errorf("defaults %+v", c.Vuln)
	}
	c.Vuln.Ecosystems = []string{"npm", "Maven"}
	c.Vuln.SyncInterval = 0
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `"Maven" is not one of`) {
		t.Errorf("unknown ecosystem: %v", err)
	}
	c.Vuln.Enabled = false
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "vuln.") {
		t.Errorf("disabled vuln still validated: %v", err)
	}
}

func TestValidateReportsEverything(t *testing.T) {
	t.Parallel()
	_, err := cpconfig.Load("", env(map[string]string{
		"AIRLOCK_LISTEN": "nope", "AIRLOCK_AUTH_ADMIN_TOKEN": "short", "AIRLOCK_DATABASE_MAX_CONNS": "-1",
		"AIRLOCK_TLS_CERT_FILE": "c", "AIRLOCK_LEDGER_HOT": "-1h",
		"AIRLOCK_JOBS_WORKERS": "0", "AIRLOCK_VULN_OSV_URL": "osv.dev", "AIRLOCK_VULN_SYNC_INTERVAL": "1s",
		"AIRLOCK_WEBHOOKS_URL":    "hooks.example/t0ps3cret",
		"AIRLOCK_UPSTREAM_SOURCE": "deps.dev", "AIRLOCK_UPSTREAM_POLL_EVERY": "0s", "AIRLOCK_UPSTREAM_WINDOW": "400d",
		"AIRLOCK_UPSTREAM_REGISTRIES_GO": "https://u:p@goproxy.internal", "AIRLOCK_UPSTREAM_REGISTRIES_NPM": "npm.internal",
	}))
	if err == nil {
		t.Fatal("invalid config accepted")
	}
	for _, want := range []string{
		"listen", "tls.cert_file and tls.key_file", "database.url is required", "max_conns", "admin_token must be at least 32 characters (it has 5)", "ledger.hot is negative", "snapshot.signing_key_file is required",
		"jobs.workers 0", "vuln.osv_url", "vuln.sync_interval 1s", "webhooks.url is not",
		`upstream.source "deps.dev"`, "upstream.poll_every 0s", "upstream.window 9600h", "upstream.registries.go is not", "upstream.registries.npm is not",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "short") || strings.Contains(err.Error(), "t0ps3cret") || strings.Contains(err.Error(), "u:p") {
		t.Errorf("error %q reveals a secret", err)
	}
	_, err = cpconfig.Load("", env(map[string]string{
		"AIRLOCK_TLS_DISABLED": "true", "AIRLOCK_TLS_KEY_FILE": "k",
		"AIRLOCK_DATABASE_URL": "postgres://db/x", "AIRLOCK_AUTH_ADMIN_TOKEN": token,
	}))
	if err == nil || !strings.Contains(err.Error(), "tls.disabled is set together") {
		t.Errorf("tls conflict: %v", err)
	}
}

func TestWebhookEndpoints(t *testing.T) {
	t.Parallel()
	base := map[string]string{
		"AIRLOCK_TLS_DISABLED": "true", "AIRLOCK_DATABASE_URL": "postgres://db/x", "AIRLOCK_AUTH_ADMIN_TOKEN": token,
		"AIRLOCK_SNAPSHOT_SIGNING_KEY_FILE": "/k.pem", "AIRLOCK_WEBHOOKS_URL": "https://hooks.example/all",
		"AIRLOCK_WEBHOOKS_SECRET": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
	}
	load := func(yaml string) (cpconfig.Config, error) {
		path := filepath.Join(t.TempDir(), "cp.yaml")
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return cpconfig.Load(path, env(base))
	}
	c, err := load("webhooks:\n  endpoints:\n    - {name: sec, url: 'https://sec.example/h', events: [finding.*, waiver.expired]}\n")
	if err != nil {
		t.Fatal(err)
	}
	all := c.Webhooks.All()
	if len(all) != 2 || all[0].Name != "default" || all[0].Secret.Empty() || all[1].Name != "sec" || len(all[1].Events) != 2 {
		t.Errorf("endpoints %+v", all)
	}
	_, err = load(`webhooks:
  endpoints:
    - {name: Bad_Name, url: 'https://x.example'}
    - {name: default, url: 'https://x.example'}
    - {name: ok, url: 'ftp://s3cr3t@x.example', secret: whsec_c2hvcnQ=, events: [finding, 'Finding.*']}
`)
	if err == nil {
		t.Fatal("invalid endpoints accepted")
	}
	for _, want := range []string{
		`endpoints[0].name "Bad_Name"`, `endpoints[1].name "default" is used twice`, "endpoints[2].url is not",
		"endpoints[2].secret key is not 24 to 64 bytes", `endpoints[2].events: "finding"`, `endpoints[2].events: "Finding.*"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "c2hvcnQ") {
		t.Errorf("error %q reveals a secret", err)
	}
}

func TestDTrack(t *testing.T) {
	t.Parallel()
	vars := func(extra map[string]string) map[string]string {
		m := map[string]string{
			"AIRLOCK_TLS_DISABLED": "true", "AIRLOCK_DATABASE_URL": "postgres://db/x", "AIRLOCK_AUTH_ADMIN_TOKEN": token,
			"AIRLOCK_SNAPSHOT_SIGNING_KEY_FILE": "/k.pem",
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	c, err := cpconfig.Load("", env(vars(nil)))
	if err != nil || c.DTrack.Enabled() {
		t.Fatalf("off by default: %+v %v", c.DTrack, err)
	}
	c, err = cpconfig.Load("", env(vars(map[string]string{"AIRLOCK_DTRACK_URL": "https://dt.example", "AIRLOCK_DTRACK_API_KEY": "odt_x"})))
	if err != nil || !c.DTrack.Enabled() || c.DTrack.PullEvery.D() != time.Hour || c.DTrack.UploadDelay.D() != time.Minute {
		t.Fatalf("on: %+v %v", c.DTrack, err)
	}
	for name, extra := range map[string]map[string]string{
		"no key":     {"AIRLOCK_DTRACK_URL": "https://dt.example"},
		"key no url": {"AIRLOCK_DTRACK_API_KEY": "odt_x"},
		"bad url":    {"AIRLOCK_DTRACK_URL": "ftp://user:s3cr3t@dt.example", "AIRLOCK_DTRACK_API_KEY": "odt_x"},
		"no vuln":    {"AIRLOCK_DTRACK_URL": "https://dt.example", "AIRLOCK_DTRACK_API_KEY": "odt_x", "AIRLOCK_VULN_ENABLED": "false"},
		"pull":       {"AIRLOCK_DTRACK_URL": "https://dt.example", "AIRLOCK_DTRACK_API_KEY": "odt_x", "AIRLOCK_DTRACK_PULL_EVERY": "1s"},
	} {
		_, err := cpconfig.Load("", env(vars(extra)))
		if err == nil || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStorage(t *testing.T) {
	t.Parallel()
	vars := func(extra map[string]string) map[string]string {
		m := map[string]string{
			"AIRLOCK_TLS_DISABLED": "true", "AIRLOCK_DATABASE_URL": "postgres://db/x", "AIRLOCK_AUTH_ADMIN_TOKEN": token,
			"AIRLOCK_SNAPSHOT_SIGNING_KEY_FILE": "/k.pem",
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	c, err := cpconfig.Load("", env(vars(nil)))
	if err != nil || c.Storage.Enabled() || c.Storage.LinkTTL.D() != 15*time.Minute {
		t.Fatalf("off by default: %+v %v", c.Storage, err)
	}
	if c, err := cpconfig.Load("", env(vars(map[string]string{"AIRLOCK_LEDGER_HOT": "30d", "AIRLOCK_STORAGE_URL": "file:///s"}))); err != nil || c.Ledger.Hot.D() != 30*24*time.Hour {
		t.Errorf("hot with storage: %v", err)
	}
	for _, u := range []string{"file:///var/lib/airlock/storage", "s3://bucket", "s3://bucket?endpoint=http://s3:9000&use_path_style=true"} {
		if c, err := cpconfig.Load("", env(vars(map[string]string{"AIRLOCK_STORAGE_URL": u}))); err != nil || !c.Storage.Enabled() {
			t.Errorf("%s: %v", u, err)
		}
	}
	for name, extra := range map[string]map[string]string{
		"scheme":   {"AIRLOCK_STORAGE_URL": "gs://user:s3cr3t@bucket"},
		"relative": {"AIRLOCK_STORAGE_URL": "file://data/x"},
		"bucket":   {"AIRLOCK_STORAGE_URL": "s3:///x"},
		"ttl":      {"AIRLOCK_STORAGE_LINK_TTL": "10s"},
		// The archive sweep needs somewhere to put what it moves, and a
		// window long enough for spooled events.
		"hot without storage": {"AIRLOCK_LEDGER_HOT": "90d"},
		"hot too short":       {"AIRLOCK_LEDGER_HOT": "7d", "AIRLOCK_STORAGE_URL": "file:///s"},
	} {
		_, err := cpconfig.Load("", env(vars(extra)))
		if err == nil || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
