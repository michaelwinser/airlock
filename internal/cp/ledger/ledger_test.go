package ledger_test

import (
	"net/netip"
	"testing"

	"github.com/michaelwinser/airlock/internal/cp/ledger"
)

func TestNetwork(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"10.1.2.3": "10.1.2.0/24", "::ffff:10.1.2.3": "10.1.2.0/24",
		"2001:db8:a:b:c:d:e:f": "2001:db8:a:b::/64",
	} {
		if got := ledger.Network(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("Network(%s) = %s, want %s", in, got, want)
		}
	}
	if got := ledger.Network(netip.Addr{}); got.IsValid() {
		t.Errorf("Network of no address = %v, want invalid", got)
	}
}
