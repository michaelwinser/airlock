package identity

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/michaelwinser/airlock/internal/shared/secret"
)

// People sign in with local accounts (ADR-0020): a users file names each
// person, their bcrypt password hash and their roles. A session token,
// kept hashed, then stands for them until it expires or they sign out.
// Their roles are read from the file on every request, so taking a role
// away takes effect at once.

// Role is what a person may do (DESIGN §10).
type Role string

// The roles. An approver role names a group: approver:security.
const (
	RoleViewer      Role = "viewer"       // reads everything people may read
	RoleDeveloper   Role = "developer"    // and asks for approvals, runs dry runs and exports
	RolePolicyAdmin Role = "policy-admin" // and changes policies, waivers and VEX
	RoleAdmin       Role = "admin"        // everything the admin token may do
	approverPrefix       = "approver:"
)

// ApproverRole is the role that decides approvals for group.
func ApproverRole(group string) Role { return Role(approverPrefix + group) }

// ParseRole checks a role's spelling.
func ParseRole(s string) (Role, error) {
	switch r := Role(s); r {
	case RoleViewer, RoleDeveloper, RolePolicyAdmin, RoleAdmin:
		return r, nil
	}
	if g, ok := strings.CutPrefix(s, approverPrefix); ok && validGroup(g) {
		return Role(s), nil
	}
	return "", fmt.Errorf("%w role %q: want viewer, developer, policy-admin, admin or approver:<group>", ErrInvalid, s)
}

func validGroup(g string) bool {
	if g == "" || len(g) > 64 {
		return false
	}
	for _, c := range g {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// Group is the group an approver role names, if it is one.
func (r Role) Group() (string, bool) { return strings.CutPrefix(string(r), approverPrefix) }

// rank orders the roles that include one another; approver roles include
// viewer only.
var rank = map[Role]int{RoleViewer: 1, RoleDeveloper: 2, RolePolicyAdmin: 3, RoleAdmin: 4}

// User is a person, as the users file has them.
type User struct {
	Name  string
	Roles []Role
}

// Can reports whether u holds want, or a role that includes it. An
// approver role is held only as itself (or by an admin).
func (u User) Can(want Role) bool {
	if _, ok := want.Group(); ok {
		return slices.Contains(u.Roles, want) || slices.Contains(u.Roles, RoleAdmin)
	}
	for _, r := range u.Roles {
		if _, ok := r.Group(); ok && want == RoleViewer {
			return true
		}
		if rank[r] >= rank[want] {
			return true
		}
	}
	return false
}

// Approves reports whether u may decide an approval request that groups
// want approved by: an admin, or an approver of one of them; a request
// naming no group takes any approver.
func (u User) Approves(groups []string) bool {
	if slices.Contains(u.Roles, RoleAdmin) {
		return true
	}
	for _, r := range u.Roles {
		g, ok := r.Group()
		if ok && (len(groups) == 0 || slices.Contains(groups, g)) {
			return true
		}
	}
	return false
}

// Accounts are the people who may sign in.
type Accounts interface {
	// Check returns the user name and password belong to, or
	// ErrUnauthenticated, taking as long either way.
	Check(name, password string) (User, error)
	// User returns the named user, or ErrNotFound.
	User(name string) (User, error)
}

// SessionTokenPrefix starts every session token.
const SessionTokenPrefix = "als_"

// Session is a person signed in.
type Session struct {
	ID        string
	User      string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Sessions keeps sessions, as SHA-256 hashes of their tokens.
type Sessions interface {
	// StartSession signs user in until ttl from now, auditing it, and
	// returns the session and its token, which is shown once.
	StartSession(ctx context.Context, user string, ttl time.Duration) (Session, secret.String, error)
	// SessionByToken returns the live session token names, or
	// ErrUnauthenticated.
	SessionByToken(ctx context.Context, token string) (Session, error)
	// EndSession signs the session out, auditing it.
	EndSession(ctx context.Context, s Session) error
}
