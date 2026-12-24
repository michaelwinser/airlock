package webhook

import (
	"strings"
	"testing"
	"time"

	"github.com/michaelwinser/airlock/internal/cp/connectors"
)

// The example in the Standard Webhooks specification
// (github.com/standard-webhooks/standard-webhooks, spec/standard-webhooks.md).
func TestSignSpecExample(t *testing.T) {
	key, err := connectors.ParseWebhookSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	if err != nil {
		t.Fatal(err)
	}
	got := Sign(key, "msg_p5jXN8AQM9LWM0D4loKWxJek", time.Unix(1614265330, 0), []byte(`{"test": 2432232314}`))
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; got != want {
		t.Errorf("Sign = %s, want %s", got, want)
	}
}

func TestParseWebhookSecret(t *testing.T) {
	for _, s := range []string{"", "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "whsec_not base64!", "whsec_c2hvcnQ="} {
		if _, err := connectors.ParseWebhookSecret(s); err == nil {
			t.Errorf("connectors.ParseWebhookSecret(%q): no error", s)
		} else if s != "" && strings.Contains(err.Error(), s) {
			t.Errorf("connectors.ParseWebhookSecret(%q): error %q shows the secret", s, err)
		}
	}
}
