package secret_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/michaelwinser/airlock/internal/shared/secret"
)

func TestNeverPrinted(t *testing.T) {
	t.Parallel()
	s := secret.New("hunter2")
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "token", s)
	js, err := json.Marshal(struct{ T secret.String }{s})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"%v": fmt.Sprintf("%v", s), "String": s.String(), "%+v": fmt.Sprintf("%+v", struct{ T secret.String }{s}),
		"%#v": fmt.Sprintf("%#v", s), "slog": logged.String(), "json": string(js),
	} {
		if strings.Contains(out, "hunter2") || !strings.Contains(out, secret.Redacted) {
			t.Errorf("%s: %q", name, out)
		}
	}
}

func TestSetAndCompare(t *testing.T) {
	t.Parallel()
	var cfg struct {
		Token secret.String `yaml:"token"`
	}
	if err := yaml.Unmarshal([]byte("token: hunter2\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Token.Reveal() != "hunter2" || cfg.Token.Empty() {
		t.Fatalf("decoded %q", cfg.Token.Reveal())
	}
	if !cfg.Token.Equal("hunter2") || cfg.Token.Equal("hunter3") || cfg.Token.Equal("") {
		t.Error("Equal compares wrongly")
	}
	if !(secret.String{}).Empty() {
		t.Error("zero value not empty")
	}
}
