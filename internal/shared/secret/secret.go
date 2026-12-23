// Package secret holds values that must never be logged (CODE-SEC-1):
// tokens, keys, passwords and URLs with credentials. A String prints as
// [REDACTED] through fmt, slog and encoding/json; Reveal is the only way to
// read it, so every use of the plain value is easy to find in review.
package secret

import (
	"crypto/subtle"
	"log/slog"
)

// Redacted is what a String shows instead of its value.
const Redacted = "[REDACTED]"

// String is a secret string. Its zero value is empty.
type String struct{ v string }

// New wraps v.
func New(v string) String { return String{v: v} }

// Reveal returns the plain value.
func (s String) Reveal() string { return s.v }

// Empty reports whether the value is empty.
func (s String) Empty() bool { return s.v == "" }

// Equal compares in constant time (CODE-SEC-2).
func (s String) Equal(plain string) bool {
	return subtle.ConstantTimeCompare([]byte(s.v), []byte(plain)) == 1
}

// String implements fmt.Stringer.
func (s String) String() string { return Redacted }

// GoString implements fmt.GoStringer, for %#v.
func (s String) GoString() string { return Redacted }

// LogValue implements slog.LogValuer.
func (s String) LogValue() slog.Value { return slog.StringValue(Redacted) }

// MarshalText implements encoding.TextMarshaler, so JSON and YAML output
// redact too.
func (s String) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// UnmarshalText implements encoding.TextUnmarshaler, so configuration files
// and AIRLOCK_* variables can set it.
func (s *String) UnmarshalText(b []byte) error {
	s.v = string(b)
	return nil
}
