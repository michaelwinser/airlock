package password

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHash(t *testing.T) {
	t.Parallel()
	h, err := Hash("twelve chars!")
	if err != nil {
		t.Fatal(err)
	}
	if cost, _ := bcrypt.Cost([]byte(h)); cost != DefaultCost || !Valid(h) || Check([]byte(h), "twelve chars!") != nil {
		t.Errorf("hash %q", h)
	}
	if Check([]byte(h), "twelve chars?") == nil {
		t.Error("a wrong password checked")
	}
	if _, err := Hash("short"); err == nil {
		t.Error("a short password hashed")
	}
	if _, err := Hash(strings.Repeat("x", 73)); err == nil {
		t.Error("a password over 72 bytes hashed")
	}
	weak, _ := bcrypt.GenerateFromPassword([]byte("x"), bcrypt.MinCost)
	if Valid(string(weak)) || Valid("hunter2") {
		t.Error("a weak or plain value is valid")
	}
}
