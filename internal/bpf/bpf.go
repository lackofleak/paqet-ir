//go:build linux

package bpf

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"paqet/internal/irconfig"
)

const (
	RoleKharej = irconfig.RoleKharej
	RoleIran   = irconfig.RoleIran
)

// FilterOptions describes the exact peers, optional IPv6 rotation subnet, role,
// and tunnel port used to construct strictly scoped libpcap BPF expressions.
type FilterOptions struct {
	Role             string // "kharej" or "iran"
	TunnelPort       uint16 // Required (1..65535)
	PeerIPv4         string // Optional peer IPv4 address
	PeerIPv6         string // Optional peer IPv6 address
	IPv6RotationCIDR string // Optional IPv6 /64 (or smaller) source rotation CIDR
}

// FromConfig builds FilterOptions directly from a validated irconfig.Config.
func FromConfig(cfg *irconfig.Config) FilterOptions {
	if cfg == nil {
		return FilterOptions{}
	}
	opts := FilterOptions{
		Role:       cfg.Role,
		TunnelPort: cfg.Network.TunnelPort,
	}
	switch cfg.Network.Mode {
	case irconfig.ModeIPv4:
		opts.PeerIPv4 = cfg.Network.PeerIPv4
	case irconfig.ModeIPv6:
		opts.PeerIPv6 = cfg.Network.PeerIPv6
		opts.IPv6RotationCIDR = cfg.Network.IPv6RotationCIDR
	default: // dual
		opts.PeerIPv4 = cfg.Network.PeerIPv4
		opts.PeerIPv6 = cfg.Network.PeerIPv6
		opts.IPv6RotationCIDR = cfg.Network.IPv6RotationCIDR
	}
	return opts
}

// BuildRxFilter returns a strict libpcap BPF expression scoped ONLY to the configured
// peer IPv4/IPv6 endpoints (and optional IPv6 rotation subnet on Kharej) plus tunnel_port,
// ensuring co-located host-networked Xray and Caddy traffic never enters userspace.
//
// Directional semantics:
//   - kharej: matches inbound packets from Iran (`src host`/`src net`) to `dst port <tunnel_port>`.
//   - iran:   matches inbound packets from Kharej (`src host`) with `src port <tunnel_port>`.
func BuildRxFilter(opts FilterOptions) (string, error) {
	v4, v6, cidr6, err := validateOptions(opts)
	if err != nil {
		return "", err
	}

	portExpr := fmt.Sprintf("dst port %d", opts.TunnelPort)
	if opts.Role == RoleIran {
		portExpr = fmt.Sprintf("src port %d", opts.TunnelPort)
	}

	var clauses []string

	if v4.IsValid() {
		clauses = append(clauses, fmt.Sprintf("ip and tcp and src host %s and %s", v4.String(), portExpr))
	}

	if v6.IsValid() || (opts.Role == RoleKharej && cidr6.IsValid()) {
		peerExpr := buildIPv6PeerExpr("src", opts.Role == RoleKharej, v6, cidr6)
		clauses = append(clauses, fmt.Sprintf("ip6 and tcp and %s and %s", peerExpr, portExpr))
	}

	if len(clauses) == 0 {
		return "", errors.New("bpf: at least one peer IP (peer_ipv4 or peer_ipv6) is required")
	}
	return joinClauses(clauses), nil
}

// BuildCanaryFilter returns a dedicated outbound-scoped libpcap BPF expression for the
// Phase 2 startup RST-Leak Canary. It matches ONLY outbound kernel-generated TCP RST
// packets targeting the configured peer(s) on the tunnel port, without polluting normal RX filters.
//
// Note on libpcap IPv6 TCP flag matching:
// Classic BPF `tcp[tcpflags]` only applies to IPv4 headers in libpcap. For IPv6 (40-byte
// base header with Next Header = 6 = TCP at byte 6), TCP flags live at `ip6[53]` (40 + 13),
// and the RST bit is 0x04 (`ip6[6] == 6 and ip6[53] & 4 != 0`).
func BuildCanaryFilter(opts FilterOptions) (string, error) {
	v4, v6, cidr6, err := validateOptions(opts)
	if err != nil {
		return "", err
	}

	// Outbound RST direction is the inverse of RX:
	// - kharej kernel emits RST from `src port <tunnel_port>` toward Iran (`dst host`/`dst net`).
	// - iran kernel emits RST toward Kharej (`dst host`) and `dst port <tunnel_port>`.
	portExpr := fmt.Sprintf("src port %d", opts.TunnelPort)
	if opts.Role == RoleIran {
		portExpr = fmt.Sprintf("dst port %d", opts.TunnelPort)
	}

	var clauses []string

	if v4.IsValid() {
		clauses = append(clauses, fmt.Sprintf(
			"ip and tcp and dst host %s and %s and (tcp[tcpflags] & tcp-rst != 0)",
			v4.String(), portExpr,
		))
	}

	if v6.IsValid() || (opts.Role == RoleKharej && cidr6.IsValid()) {
		peerExpr := buildIPv6PeerExpr("dst", opts.Role == RoleKharej, v6, cidr6)
		clauses = append(clauses, fmt.Sprintf(
			"ip6 and tcp and %s and %s and (ip6[6] == 6 and ip6[53] & 4 != 0)",
			peerExpr, portExpr,
		))
	}

	if len(clauses) == 0 {
		return "", errors.New("bpf: at least one peer IP (peer_ipv4 or peer_ipv6) is required")
	}
	return joinClauses(clauses), nil
}

func buildIPv6PeerExpr(dir string, includeCIDR bool, peer6 netip.Addr, cidr6 netip.Prefix) string {
	if includeCIDR && cidr6.IsValid() {
		masked := cidr6.Masked()
		if !peer6.IsValid() || masked.Contains(peer6) {
			return fmt.Sprintf("%s net %s", dir, masked.String())
		}
		return fmt.Sprintf("(%s host %s or %s net %s)", dir, peer6.String(), dir, masked.String())
	}
	return fmt.Sprintf("%s host %s", dir, peer6.String())
}

func joinClauses(clauses []string) string {
	if len(clauses) == 1 {
		return clauses[0]
	}
	wrapped := make([]string, len(clauses))
	for i, c := range clauses {
		wrapped[i] = "(" + c + ")"
	}
	return strings.Join(wrapped, " or ")
}

func validateOptions(opts FilterOptions) (netip.Addr, netip.Addr, netip.Prefix, error) {
	if opts.Role != RoleKharej && opts.Role != RoleIran {
		return netip.Addr{}, netip.Addr{}, netip.Prefix{}, fmt.Errorf("bpf: role must be %q or %q (got %q)", RoleKharej, RoleIran, opts.Role)
	}
	if opts.TunnelPort == 0 {
		return netip.Addr{}, netip.Addr{}, netip.Prefix{}, errors.New("bpf: tunnel_port must be in [1, 65535]")
	}

	var v4, v6 netip.Addr
	var cidr6 netip.Prefix

	if s := strings.TrimSpace(opts.PeerIPv4); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return netip.Addr{}, netip.Addr{}, netip.Prefix{}, fmt.Errorf("bpf: invalid peer_ipv4 %q", s)
		}
		v4 = a
	}

	if s := strings.TrimSpace(opts.PeerIPv6); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is6() || a.Is4In6() {
			return netip.Addr{}, netip.Addr{}, netip.Prefix{}, fmt.Errorf("bpf: invalid peer_ipv6 %q", s)
		}
		v6 = a
	}

	if s := strings.TrimSpace(opts.IPv6RotationCIDR); s != "" {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			return netip.Addr{}, netip.Addr{}, netip.Prefix{}, fmt.Errorf("bpf: invalid ipv6_rotation_cidr %q", s)
		}
		if p.Bits() < 64 || p.Bits() > 128 {
			return netip.Addr{}, netip.Addr{}, netip.Prefix{}, fmt.Errorf("bpf: ipv6_rotation_cidr %q must be /64 or smaller", s)
		}
		cidr6 = p.Masked()
	}

	return v4, v6, cidr6, nil
}
