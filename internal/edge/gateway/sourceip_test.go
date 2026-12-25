package gateway

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestSourceIP(t *testing.T) {
	t.Parallel()
	proxies := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("10.0.0.5/32")}
	for _, c := range []struct {
		name, peer string
		xff        []string
		trusted    []netip.Prefix
		want       string
	}{
		{"no proxies configured: the peer, header ignored", "172.18.0.1:5000", []string{"203.0.113.7"}, nil, "172.18.0.1"},
		{"an untrusted peer's header is ignored", "192.168.1.9:5000", []string{"203.0.113.7"}, proxies, "192.168.1.9"},
		{"a trusted proxy: its client", "172.18.0.1:5000", []string{"192.168.1.20"}, proxies, "192.168.1.20"},
		{"a client's forged entry is skipped", "172.18.0.1:5000", []string{"6.6.6.6, 192.168.1.20"}, proxies, "192.168.1.20"},
		{"two proxies in a row", "172.18.0.1:5000", []string{"192.168.1.20", "10.0.0.5"}, proxies, "192.168.1.20"},
		{"a trusted proxy without the header", "172.18.0.1:5000", nil, proxies, "172.18.0.1"},
		{"garbage stops the walk", "172.18.0.1:5000", []string{"192.168.1.20, nonsense, 10.0.0.5"}, proxies, "10.0.0.5"},
		{"IPv6 and mapped IPv4", "[::ffff:172.18.0.1]:5000", []string{"2001:db8::1"}, proxies, "2001:db8::1"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.RemoteAddr = c.peer
		for _, h := range c.xff {
			r.Header.Add("X-Forwarded-For", h)
		}
		if got := sourceIP(r, c.trusted); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// FuzzSourceIP: whatever a client sends, the result is the peer or an
// address the header named, never something else.
func FuzzSourceIP(f *testing.F) {
	f.Add("192.168.1.20")
	f.Add("6.6.6.6, 192.168.1.20, 10.0.0.5")
	f.Add(", ,::1,")
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("10.0.0.0/8")}
	f.Fuzz(func(t *testing.T, xff string) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.RemoteAddr = "172.18.0.1:5000"
		r.Header.Set("X-Forwarded-For", xff)
		got := sourceIP(r, trusted)
		if got == "172.18.0.1" {
			return
		}
		a, err := netip.ParseAddr(got)
		if err != nil {
			t.Fatalf("%q from %q is not an address", got, xff)
		}
		found := false
		for h := range strings.SplitSeq(xff, ",") {
			if b, err := netip.ParseAddr(strings.TrimSpace(h)); err == nil && b.Unmap() == a {
				found = true
			}
		}
		if !found {
			t.Fatalf("%q is not in %q", got, xff)
		}
	})
}
