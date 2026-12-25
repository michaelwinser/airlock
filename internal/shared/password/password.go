// Package password hashes people's passwords for the users file
// (ADR-0020) with bcrypt: airlockctl writes hashes, the control plane
// checks them.
package password

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

// MinCost is the least bcrypt cost the control plane accepts; Hash uses
// DefaultCost.
const (
	MinCost     = 10
	DefaultCost = 12
	MinLength   = 12
	MaxLength   = 72 // bcrypt reads no further
)

// Hash returns the bcrypt hash of pw.
func Hash(pw string) (string, error) {
	if len(pw) < MinLength {
		return "", fmt.Errorf("a password needs at least %d characters", MinLength)
	}
	if len(pw) > MaxLength {
		return "", fmt.Errorf("a password can have at most %d bytes (bcrypt's limit)", MaxLength)
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(h), nil
}

// ErrMismatch is a password that is not the hash's.
var ErrMismatch = errors.New("password does not match")

// Check reports whether pw is the password hash was made from.
func Check(hash []byte, pw string) error {
	if bcrypt.CompareHashAndPassword(hash, []byte(pw)) != nil {
		return ErrMismatch
	}
	return nil
}

// Valid reports whether hash is a bcrypt hash of at least MinCost.
func Valid(hash string) bool {
	cost, err := bcrypt.Cost([]byte(hash))
	return err == nil && cost >= MinCost
}
