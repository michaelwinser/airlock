package identity_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/michaelwinser/airlock/internal/shared/identity"
)

func TestParse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in      string
		want    identity.Identity
		wantErr string // substring of the error; empty for success
	}{
		{in: "payments-api", want: identity.Identity{Project: "payments-api"}},
		{in: "payments-api~build-0123", want: identity.Identity{Project: "payments-api", Build: "build-0123"}},
		{in: "team-a/payments-api~12345", want: identity.Identity{Project: "team-a/payments-api", Build: "12345"}},
		{in: "a.b_c/d0~Run.7_x-Y", want: identity.Identity{Project: "a.b_c/d0", Build: "Run.7_x-Y"}},
		{in: "0", want: identity.Identity{Project: "0"}},
		{in: strings.Repeat("a", 128) + "~" + strings.Repeat("B", 128), want: identity.Identity{Project: strings.Repeat("a", 128), Build: strings.Repeat("B", 128)}},

		{in: "", wantErr: "project name is empty"},
		{in: "~build", wantErr: "project name is empty"},
		{in: "Payments", wantErr: "start with a lowercase letter or digit"},
		{in: "payMents", wantErr: "project names are lowercase"},
		{in: "team-a//api", wantErr: "empty path segment"},
		{in: "/api", wantErr: "empty path segment"},
		{in: "api/", wantErr: "empty path segment"},
		{in: "-api", wantErr: "must start with"},
		{in: "team/../api", wantErr: "must start with"},
		{in: "pay ments", wantErr: `contains " "`},
		{in: "pay%2Fments", wantErr: `contains "%"`},
		{in: "payments:x", wantErr: `contains ":"`},
		{in: "payments~", wantErr: "build after \"~\" is empty"},
		{in: "payments~-1", wantErr: "must start with a letter or digit"},
		{in: "payments~1~2", wantErr: `contains "~"`},
		{in: "payments~1/2", wantErr: `contains "/"`},
		{in: strings.Repeat("a", 129), wantErr: "longer than 128"},
		{in: "a~" + strings.Repeat("1", 129), wantErr: "longer than 128"},
		{in: "anonymous:", wantErr: `contains ":"`},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			got, err := identity.Parse(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !errors.Is(err, identity.ErrInvalid) {
					t.Fatalf("Parse(%q) error = %v, want ErrInvalid containing %q", tc.in, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%q): %v", tc.in, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Parse(%q) (-want +got):\n%s", tc.in, diff)
			}
			if got.String() != tc.in {
				t.Errorf("String() = %q, want %q", got.String(), tc.in)
			}
		})
	}
}

// FuzzParse checks that any accepted input round-trips through String
// unchanged and that rejections always wrap ErrInvalid (ARCH-SEC-5).
func FuzzParse(f *testing.F) {
	for _, s := range []string{"payments-api", "team-a/payments-api~build-0123", "", "~", "a~b~c", "A", "a//b", "a\x00b", "é"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		id, err := identity.Parse(s)
		if err != nil {
			if !errors.Is(err, identity.ErrInvalid) {
				t.Fatalf("Parse(%q) error %v does not wrap ErrInvalid", s, err)
			}
			return
		}
		if id.String() != s {
			t.Fatalf("Parse(%q).String() = %q", s, id.String())
		}
		again, err := identity.Parse(id.String())
		if err != nil || again != id {
			t.Fatalf("reparse of %q: %v, %v", s, again, err)
		}
	})
}
