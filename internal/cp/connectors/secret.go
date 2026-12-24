package connectors

import (
	"encoding/base64"
	"errors"
	"strings"
)

// DefaultWebhook names the webhook endpoint configured as webhooks.url.
const DefaultWebhook = "default"

// secretPrefix starts a Standard Webhooks secret: whsec_ and the key in
// base64.
const secretPrefix = "whsec_"

// Key lengths Standard Webhooks allows.
const (
	minKey = 24
	maxKey = 64
)

// ParseWebhookSecret decodes a Standard Webhooks secret (whsec_ and the key in
// base64). The error never contains the secret.
func ParseWebhookSecret(s string) ([]byte, error) {
	b64, ok := strings.CutPrefix(s, secretPrefix)
	if !ok {
		return nil, errors.New("does not start with " + secretPrefix)
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("is not " + secretPrefix + " and base64")
	}
	if len(key) < minKey || len(key) > maxKey {
		return nil, errors.New("key is not 24 to 64 bytes (generate one with: echo whsec_$(openssl rand -base64 32))")
	}
	return key, nil
}
