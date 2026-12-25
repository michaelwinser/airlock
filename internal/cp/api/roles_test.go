package api

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/michaelwinser/airlock/internal/cp/identity"
)

// TestRolesCoverEveryOperation: every operation in the API names the role
// a person needs, unless it is the data plane's or signing in.
func TestRolesCoverEveryOperation(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for path, ops := range spec.Paths {
		for method := range ops {
			if method == "parameters" {
				continue
			}
			op := strings.ToUpper(method) + " " + path
			seen[op] = true
			if _, ok := roles[op]; !ok && !edgeRoutes[op] && op != signIn {
				t.Errorf("%s names no role (roles.go)", op)
			}
		}
	}
	for op := range roles {
		if !seen[op] {
			t.Errorf("roles.go names %s, which the API does not have", op)
		}
	}
}

func TestPersonMay(t *testing.T) {
	t.Parallel()
	u := func(r ...identity.Role) identity.User { return identity.User{Name: "u", Roles: r} }
	sec := identity.ApproverRole("security")
	for _, tc := range []struct {
		u   identity.User
		op  string
		may bool
	}{
		{u(identity.RoleViewer), "GET /v1/findings", true},
		{u(identity.RoleViewer), "POST /v1/approvals", false},
		{u(identity.RoleViewer), "GET /v1/exports", false},
		{u(identity.RoleDeveloper), "POST /v1/approvals", true},
		{u(identity.RoleDeveloper), "POST /v1/approvals:decide", false},
		{u(sec), "POST /v1/approvals:decide", true},
		{u(sec), "GET /v1/projects", true},
		{u(sec), "POST /v1/waivers", false},
		{u(identity.RolePolicyAdmin), "POST /v1/waivers", true},
		{u(identity.RolePolicyAdmin), "POST /v1/approvals:decide", false},
		{u(identity.RolePolicyAdmin), "POST /v1/projects", false},
		{u(identity.RoleAdmin), "POST /v1/projects", true},
		{u(identity.RoleAdmin), "POST /v1/approvals:decide", true},
		{u(identity.RoleAdmin), "POST /v1/dataplane/events", false},
	} {
		if got := personMay(tc.u, tc.op); got != tc.may {
			t.Errorf("%v %s: %v", tc.u.Roles, tc.op, got)
		}
	}
}

func TestAttributed(t *testing.T) {
	t.Parallel()
	alice := context.WithValue(t.Context(), principalKey{}, principal{kind: principalUser, name: "alice"})
	admin := context.WithValue(t.Context(), principalKey{}, principal{kind: principalAdmin})
	if by, err := attributed(alice, ""); err != nil || by != "alice" {
		t.Errorf("empty: %q %v", by, err)
	}
	if by, err := attributed(alice, "alice"); err != nil || by != "alice" {
		t.Errorf("own name: %q %v", by, err)
	}
	var bad *badRequest
	if _, err := attributed(alice, "bob"); !errors.As(err, &bad) || !strings.Contains(err.Error(), "signed in as alice") {
		t.Errorf("another name: %v", err)
	}
	if by, _ := attributed(admin, "bob"); by != "bob" {
		t.Errorf("admin: %q", by)
	}
	if approverCheck(admin) != nil || approverCheck(alice) == nil {
		t.Error("approverCheck")
	}
}
