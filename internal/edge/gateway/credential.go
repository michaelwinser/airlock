package gateway

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

var errMalformedCredential = errors.New("the Authorization header is malformed")

// credential returns the identity a client presented in its native
// credential field (DESIGN §5.2), and whether it presented one at all:
//
//   - Basic: the username; the password is ignored in the asserted stage.
//     pip, Go (.netrc) and Bundler.
//   - Bearer: the token. npm (_authToken).
//   - a bare value with no scheme: the token. Cargo sends its registry
//     token as the whole header (https://doc.rust-lang.org/cargo/reference/registry-web-api.html#authorization).
//
// The value is percent-decoded once, so `team-a%2Fapi` from a .netrc file
// means the same as `team-a/api` from a client that decodes URL userinfo
// itself.
func credential(h http.Header) (string, bool, error) {
	auth := h.Get("Authorization")
	if auth == "" {
		return "", false, nil
	}
	scheme, rest, hasScheme := strings.Cut(auth, " ")
	switch {
	case !hasScheme:
		return unescape(auth), true, nil
	case strings.EqualFold(scheme, "Basic"):
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
		if err != nil {
			return "", true, errMalformedCredential
		}
		user, _, _ := strings.Cut(string(raw), ":")
		return unescape(user), true, nil
	case strings.EqualFold(scheme, "Bearer"):
		return unescape(strings.TrimSpace(rest)), true, nil
	default:
		return "", true, errMalformedCredential
	}
}

// unescape percent-decodes s, leaving it unchanged if it is not valid
// percent-encoding (identity.Parse then rejects the '%').
func unescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}
