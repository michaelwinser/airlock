package identity_test

import (
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/identity"
)

func TestRoles(t *testing.T) {
	t.Parallel()
	sec := identity.ApproverRole("security")
	user := func(roles ...identity.Role) identity.User { return identity.User{Name: "u", Roles: roles} }
	for _, tc := range []struct {
		u    identity.User
		want identity.Role
		can  bool
	}{
		{user(identity.RoleViewer), identity.RoleViewer, true},
		{user(identity.RoleViewer), identity.RoleDeveloper, false},
		{user(identity.RolePolicyAdmin), identity.RoleDeveloper, true},
		{user(identity.RolePolicyAdmin), identity.RoleAdmin, false},
		{user(sec), identity.RoleViewer, true},
		{user(sec), identity.RoleDeveloper, false},
		{user(sec), sec, true},
		{user(identity.RolePolicyAdmin), sec, false},
		{user(identity.RoleAdmin), sec, true},
		{user(), identity.RoleViewer, false},
	} {
		if got := tc.u.Can(tc.want); got != tc.can {
			t.Errorf("%v can %s: %v", tc.u.Roles, tc.want, got)
		}
	}
	for _, tc := range []struct {
		u      identity.User
		groups []string
		ok     bool
	}{
		{user(sec), []string{"security"}, true},
		{user(sec), []string{"legal", "security"}, true},
		{user(sec), []string{"legal"}, false},
		{user(sec), nil, true},
		{user(identity.RolePolicyAdmin), nil, false},
		{user(identity.RoleAdmin), []string{"legal"}, true},
	} {
		if got := tc.u.Approves(tc.groups); got != tc.ok {
			t.Errorf("%v approves %v: %v", tc.u.Roles, tc.groups, got)
		}
	}
	for _, s := range []string{"viewer", "admin", "approver:security", "approver:a.b-c_d"} {
		if _, err := identity.ParseRole(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"", "root", "approver:", "approver:Sec", "Viewer"} {
		if _, err := identity.ParseRole(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
