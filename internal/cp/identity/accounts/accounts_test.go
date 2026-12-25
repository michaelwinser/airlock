package accounts

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/shared/password"
)

func hashOf(t testing.TB, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), password.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func write(t *testing.T, path, body string, mod time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestCheckAndReload(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "users.yaml")
	alice := hashOf(t, "correct horse battery")
	write(t, path, "users:\n  - name: alice\n    password_hash: "+alice+"\n    roles: [approver:security, viewer, viewer]\n", time.Unix(1, 0))
	f, err := Open(path, quiet)
	if err != nil {
		t.Fatal(err)
	}
	u, err := f.Check("alice", "correct horse battery")
	if err != nil || u.Name != "alice" || len(u.Roles) != 2 || u.Roles[0] != identity.ApproverRole("security") {
		t.Fatalf("check: %+v %v", u, err)
	}
	for _, c := range [][2]string{{"alice", "wrong horse battery"}, {"bob", "correct horse battery"}, {"", ""}} {
		if _, err := f.Check(c[0], c[1]); !errors.Is(err, identity.ErrUnauthenticated) {
			t.Errorf("check %q: %v", c[0], err)
		}
	}

	// Alice loses her role and bob is added: no restart.
	write(t, path, "users:\n  - name: alice\n    password_hash: "+alice+"\n    roles: [viewer]\n  - name: bob\n    password_hash: "+hashOf(t, "bob's long password")+"\n    roles: [admin]\n", time.Unix(2, 0))
	if u, err := f.User("alice"); err != nil || len(u.Roles) != 1 || u.Roles[0] != identity.RoleViewer {
		t.Errorf("after reload: %+v %v", u, err)
	}
	if _, err := f.Check("bob", "bob's long password"); err != nil {
		t.Errorf("bob: %v", err)
	}

	// A broken file keeps the last good one.
	write(t, path, "users: [{name: alice, roles: [root]}]\n", time.Unix(3, 0))
	if _, err := f.User("bob"); err != nil {
		t.Errorf("after a bad edit: %v", err)
	}
	if _, err := f.User("carol"); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("carol: %v", err)
	}
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()
	h := hashOf(t, "a long enough password")
	weak, _ := bcrypt.GenerateFromPassword([]byte("x"), bcrypt.MinCost)
	for name, body := range map[string]string{
		"unknown key": "users:\n  - name: a\n    password: x\n",
		"bad name":    "users:\n  - name: Alice\n    password_hash: " + h + "\n    roles: [viewer]\n",
		"duplicate":   "users:\n  - {name: a, password_hash: '" + h + "', roles: [viewer]}\n  - {name: a, password_hash: '" + h + "', roles: [viewer]}\n",
		"plain text":  "users:\n  - {name: a, password_hash: hunter2hunter2, roles: [viewer]}\n",
		"weak hash":   "users:\n  - {name: a, password_hash: '" + string(weak) + "', roles: [viewer]}\n",
		"bad role":    "users:\n  - {name: a, password_hash: '" + h + "', roles: [root]}\n",
		"no roles":    "users:\n  - {name: a, password_hash: '" + h + "'}\n",
		"bad group":   "users:\n  - {name: a, password_hash: '" + h + "', roles: ['approver:Sec Team']}\n",
	} {
		if _, err := parse([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing.yaml"), quiet); err == nil {
		t.Error("a missing file opened")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("users:\n  - {name: a, password_hash: '$2a$10$abcdefghijklmnopqrstuuJ8Ffd3RvR0Ztd4x7zZ0X9S3rWj1u3Wa', roles: [viewer]}\n"))
	f.Add([]byte("users: [{name: a, roles: ['approver:x']}]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := parse(data)
		if err != nil {
			return
		}
		for name, a := range got {
			if !validName(name) || len(a.user.Roles) == 0 {
				t.Errorf("accepted %q with roles %v", name, a.user.Roles)
			}
		}
	})
}
