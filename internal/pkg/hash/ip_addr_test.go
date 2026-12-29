package hash

import (
	"net"
	"testing"
)

func TestIPAddr_IPv4MappedConsistency(t *testing.T) {
	ip4Slice := net.IP{203, 0, 113, 42}
	ip4Mapped := net.ParseIP("203.0.113.42") // 16-byte IPv4-in-IPv6 slice
	ip4ExplicitMapped := net.ParseIP("::ffff:203.0.113.42")

	if len(ip4Slice) != 4 || len(ip4Mapped) != 16 {
		t.Fatalf("unexpected slice lengths: %d, %d", len(ip4Slice), len(ip4Mapped))
	}

	const port uint16 = 443
	h1 := IPAddr(ip4Slice, port)
	h2 := IPAddr(ip4Mapped, port)
	h3 := IPAddr(ip4ExplicitMapped, port)

	if h1 != h2 || h1 != h3 {
		t.Fatalf("IPv4 hash mismatch: 4B=%#x, ParseIP=%#x, ::ffff=%#x", h1, h2, h3)
	}

	// Different port or IP must produce a different hash.
	if IPAddr(ip4Slice, 8443) == h1 {
		t.Fatalf("expected different hash for different port")
	}
	if IPAddr(net.IP{203, 0, 113, 43}, port) == h1 {
		t.Fatalf("expected different hash for different IP")
	}

	// Pure IPv6 must work and be distinct from IPv4.
	ip6 := net.ParseIP("2001:db8::1")
	h6 := IPAddr(ip6, port)
	if h6 == h1 || h6 == 0 {
		t.Fatalf("unexpected IPv6 hash: %#x", h6)
	}
	if IPAddr(ip6, 8443) == h6 {
		t.Fatalf("expected different IPv6 hash for different port")
	}
}
