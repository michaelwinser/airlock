// Package accounts reads the users file (ADR-0020, auth.users_file):
//
//	users:
//	  - name: alice
//	    password_hash: $2a$12$…   # airlockctl auth hash-password
//	    roles: [approver:security]
//
// It is read again whenever it changes, so adding or removing a user or a
// role needs no restart. A file that no longer reads keeps the last good
// one in force, and says so in the log.
package accounts

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/michaelwinser/airlock/internal/cp/identity"
	"github.com/michaelwinser/airlock/internal/shared/password"
)

// maxFile bounds the users file (ARCH-SEC-5).
const maxFile = 1 << 20

type file struct {
	Users []struct {
		Name         string   `yaml:"name"`
		PasswordHash string   `yaml:"password_hash"`
		Roles        []string `yaml:"roles"`
	} `yaml:"users"`
}

type account struct {
	user identity.User
	hash []byte
}

// File is the users file.
type File struct {
	path string
	log  *slog.Logger

	mu     sync.Mutex
	mod    time.Time
	size   int64
	byName map[string]account
	dummy  []byte // a hash to check unknown names against, for timing
}

var _ identity.Accounts = (*File)(nil)

// Open reads the users file at path, refusing one with any problem.
func Open(path string, log *slog.Logger) (*File, error) {
	f := &File{path: path, log: log}
	if err := f.reload(); err != nil {
		return nil, err
	}
	dummy, err := password.Hash("airlock: no such user")
	if err != nil {
		return nil, fmt.Errorf("users file: %w", err)
	}
	f.dummy = []byte(dummy)
	return f, nil
}

// Check implements identity.Accounts.
func (f *File) Check(name, pw string) (identity.User, error) {
	a, ok := f.lookup(name)
	h := a.hash
	if !ok {
		h = f.dummy
	}
	if err := password.Check(h, pw); err != nil || !ok {
		return identity.User{}, identity.ErrUnauthenticated
	}
	return a.user, nil
}

// User implements identity.Accounts.
func (f *File) User(name string) (identity.User, error) {
	a, ok := f.lookup(name)
	if !ok {
		return identity.User{}, fmt.Errorf("user %q: %w", name, identity.ErrNotFound)
	}
	return a.user, nil
}

func (f *File) lookup(name string) (account, bool) {
	if err := f.reload(); err != nil {
		f.log.Warn("users file not reloaded; the last good one stays in force", "path", f.path, "error", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.byName[name]
	return a, ok
}

// reload reads the file again if its size or modification time changed.
func (f *File) reload() error {
	st, err := os.Stat(f.path)
	if err != nil {
		return fmt.Errorf("users file: %w", err)
	}
	f.mu.Lock()
	same := f.byName != nil && st.ModTime().Equal(f.mod) && st.Size() == f.size
	f.mu.Unlock()
	if same {
		return nil
	}
	if st.Size() > maxFile {
		return fmt.Errorf("users file %s: over %d bytes", f.path, maxFile)
	}
	data, err := os.ReadFile(f.path)
	if err != nil {
		return fmt.Errorf("users file: %w", err)
	}
	byName, err := parse(data)
	if err != nil {
		return fmt.Errorf("users file %s: %w", f.path, err)
	}
	f.mu.Lock()
	f.byName, f.mod, f.size = byName, st.ModTime(), st.Size()
	f.mu.Unlock()
	return nil
}

// parse reads a users file, reporting every problem at once.
func parse(data []byte) (map[string]account, error) {
	var doc file
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("not a users file: %w", err)
	}
	out := map[string]account{}
	var errs []error
	for i, u := range doc.Users {
		where := fmt.Sprintf("users[%d] (%s)", i, u.Name)
		if !validName(u.Name) {
			errs = append(errs, fmt.Errorf("%s: a name is 1 to 64 lowercase letters, digits, '.', '-' or '_'", where))
		}
		if _, dup := out[u.Name]; dup {
			errs = append(errs, fmt.Errorf("%s: listed twice", where))
		}
		if !password.Valid(u.PasswordHash) {
			errs = append(errs, fmt.Errorf("%s: password_hash is not a bcrypt hash of cost %d or more (airlockctl auth hash-password)", where, password.MinCost))
		}
		roles, rerrs := parseRoles(where, u.Roles)
		errs = append(errs, rerrs...)
		out[u.Name] = account{user: identity.User{Name: u.Name, Roles: roles}, hash: []byte(u.PasswordHash)}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// parseRoles checks a user's roles, dropping repeats.
func parseRoles(where string, in []string) ([]identity.Role, []error) {
	if len(in) == 0 {
		return nil, []error{fmt.Errorf("%s: no roles", where)}
	}
	var (
		roles []identity.Role
		errs  []error
	)
	for _, s := range in {
		r, err := identity.ParseRole(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
			continue
		}
		if !slices.Contains(roles, r) {
			roles = append(roles, r)
		}
	}
	return roles, errs
}

func validName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for _, c := range n {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}
