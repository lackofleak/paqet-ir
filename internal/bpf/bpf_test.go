//go:build linux

package bpf

import (
	"testing"

	"paqet/internal/irconfig"
)

func compileVerifyRxBPF(t *testing.T, opts FilterOptions) {
	t.Helper()
	insns, err := CompileRxFilter(opts)
	if err != nil {
		t.Fatalf("CompileRxFilter failed for %+v: %v", opts, err)
	}
	if len(insns) == 0 {
		t.Fatalf("CompileRxFilter compiled empty instruction set for %+v", opts)
	}
}

func compileVerifyCanaryBPF(t *testing.T, opts FilterOptions) {
	t.Helper()
	insns, err := CompileCanaryFilter(opts)
	if err != nil {
		t.Fatalf("CompileCanaryFilter failed for %+v: %v", opts, err)
	}
	if len(insns) == 0 {
		t.Fatalf("CompileCanaryFilter compiled empty instruction set for %+v", opts)
	}
}

func TestBuildRxFilter(t *testing.T) {
	tests := []struct {
		name string
		opts FilterOptions
		want string
	}{
		{
			name: "ipv4-only kharej",
			opts: FilterOptions{
				Role:       RoleKharej,
				TunnelPort: 2053,
				PeerIPv4:   "198.51.100.10",
			},
			want: "ip and tcp and src host 198.51.100.10 and dst port 2053",
		},
		{
			name: "ipv4-only iran",
			opts: FilterOptions{
				Role:       RoleIran,
				TunnelPort: 2053,
				PeerIPv4:   "203.0.113.20",
			},
			want: "ip and tcp and src host 203.0.113.20 and src port 2053",
		},
		{
			name: "ipv6-only kharej",
			opts: FilterOptions{
				Role:       RoleKharej,
				TunnelPort: 8444,
				PeerIPv6:   "2001:db8:100::10",
			},
			want: "ip6 and tcp and src host 2001:db8:100::10 and dst port 8444",
		},
		{
			name: "ipv6-only iran",
			opts: FilterOptions{
				Role:       RoleIran,
				TunnelPort: 8444,
				PeerIPv6:   "2001:db8:200::20",
			},
			want: "ip6 and tcp and src host 2001:db8:200::20 and src port 8444",
		},
		{
			name: "dual-stack kharej without rotation",
			opts: FilterOptions{
				Role:       RoleKharej,
				TunnelPort: 2053,
				PeerIPv4:   "198.51.100.10",
				PeerIPv6:   "2001:db8:100::10",
			},
			want: "(ip and tcp and src host 198.51.100.10 and dst port 2053) or (ip6 and tcp and src host 2001:db8:100::10 and dst port 2053)",
		},
		{
			name: "dual-stack kharej with /64 rotation containing peer_ipv6",
			opts: FilterOptions{
				Role:             RoleKharej,
				TunnelPort:       2053,
				PeerIPv4:         "198.51.100.10",
				PeerIPv6:         "2001:db8:100::10",
				IPv6RotationCIDR: "2001:db8:100::10/64",
			},
			want: "(ip and tcp and src host 198.51.100.10 and dst port 2053) or (ip6 and tcp and src net 2001:db8:100::/64 and dst port 2053)",
		},
		{
			name: "ipv6 kharej with /64 rotation separate from peer_ipv6",
			opts: FilterOptions{
				Role:             RoleKharej,
				TunnelPort:       2053,
				PeerIPv6:         "2001:db8:999::10",
				IPv6RotationCIDR: "2001:db8:100::/64",
			},
			want: "ip6 and tcp and (src host 2001:db8:999::10 or src net 2001:db8:100::/64) and dst port 2053",
		},
		{
			name: "dual-stack iran with local /64 rotation ignores rotation on src match",
			opts: FilterOptions{
				Role:             RoleIran,
				TunnelPort:       2053,
				PeerIPv4:         "203.0.113.20",
				PeerIPv6:         "2001:db8:200::20",
				IPv6RotationCIDR: "2001:db8:100::/64",
			},
			want: "(ip and tcp and src host 203.0.113.20 and src port 2053) or (ip6 and tcp and src host 2001:db8:200::20 and src port 2053)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BuildRxFilter(tc.opts)
			if err != nil {
				t.Fatalf("BuildRxFilter failed: %v", err)
			}
			if got != tc.want {
				t.Fatalf("mismatch:\n got: %s\nwant: %s", got, tc.want)
			}
			compileVerifyRxBPF(t, tc.opts)
		})
	}
}

func TestBuildCanaryFilter(t *testing.T) {
	tests := []struct {
		name string
		opts FilterOptions
		want string
	}{
		{
			name: "ipv4-only kharej rst canary",
			opts: FilterOptions{
				Role:       RoleKharej,
				TunnelPort: 2053,
				PeerIPv4:   "198.51.100.10",
			},
			want: "ip and tcp and dst host 198.51.100.10 and src port 2053 and (tcp[tcpflags] & tcp-rst != 0)",
		},
		{
			name: "ipv6-only iran rst canary",
			opts: FilterOptions{
				Role:       RoleIran,
				TunnelPort: 2053,
				PeerIPv6:   "2001:db8:200::20",
			},
			want: "ip6 and tcp and dst host 2001:db8:200::20 and dst port 2053 and (ip6[6] == 6 and ip6[53] & 4 != 0)",
		},
		{
			name: "dual-stack kharej with /64 rotation rst canary",
			opts: FilterOptions{
				Role:             RoleKharej,
				TunnelPort:       2053,
				PeerIPv4:         "198.51.100.10",
				PeerIPv6:         "2001:db8:100::10",
				IPv6RotationCIDR: "2001:db8:100::/64",
			},
			want: "(ip and tcp and dst host 198.51.100.10 and src port 2053 and (tcp[tcpflags] & tcp-rst != 0)) or (ip6 and tcp and dst net 2001:db8:100::/64 and src port 2053 and (ip6[6] == 6 and ip6[53] & 4 != 0))",
		},
		{
			name: "dual-stack iran rst canary",
			opts: FilterOptions{
				Role:       RoleIran,
				TunnelPort: 2053,
				PeerIPv4:   "203.0.113.20",
				PeerIPv6:   "2001:db8:200::20",
			},
			want: "(ip and tcp and dst host 203.0.113.20 and dst port 2053 and (tcp[tcpflags] & tcp-rst != 0)) or (ip6 and tcp and dst host 2001:db8:200::20 and dst port 2053 and (ip6[6] == 6 and ip6[53] & 4 != 0))",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BuildCanaryFilter(tc.opts)
			if err != nil {
				t.Fatalf("BuildCanaryFilter failed: %v", err)
			}
			if got != tc.want {
				t.Fatalf("mismatch:\n got: %s\nwant: %s", got, tc.want)
			}
			compileVerifyCanaryBPF(t, tc.opts)
		})
	}
}

func TestFromConfigAndValidationErrors(t *testing.T) {
	cfg := &irconfig.Config{
		Role: irconfig.RoleKharej,
		Network: irconfig.NetworkConfig{
			Mode:             irconfig.ModeIPv4,
			PeerIPv4:         "198.51.100.10",
			PeerIPv6:         "2001:db8:100::10", // ignored in ipv4-only mode
			TunnelPort:       2053,
			IPv6RotationCIDR: "2001:db8:100::/64",
		},
	}
	expr, err := BuildRxFilter(FromConfig(cfg))
	if err != nil {
		t.Fatalf("BuildRxFilter(FromConfig) failed: %v", err)
	}
	want := "ip and tcp and src host 198.51.100.10 and dst port 2053"
	if expr != want {
		t.Fatalf("expected %q, got %q", want, expr)
	}
	compileVerifyRxBPF(t, FromConfig(cfg))

	badCases := []FilterOptions{
		{Role: "server", TunnelPort: 2053, PeerIPv4: "198.51.100.10"},
		{Role: RoleKharej, TunnelPort: 0, PeerIPv4: "198.51.100.10"},
		{Role: RoleKharej, TunnelPort: 2053},
		{Role: RoleKharej, TunnelPort: 2053, PeerIPv4: "2001:db8::1"},
		{Role: RoleKharej, TunnelPort: 2053, PeerIPv6: "198.51.100.10"},
		{Role: RoleKharej, TunnelPort: 2053, PeerIPv6: "2001:db8::1", IPv6RotationCIDR: "2001:db8::/48"},
	}
	for i, bc := range badCases {
		if _, err := BuildRxFilter(bc); err == nil {
			t.Errorf("case %d: expected BuildRxFilter error for %+v", i, bc)
		}
		if _, err := BuildCanaryFilter(bc); err == nil {
			t.Errorf("case %d: expected BuildCanaryFilter error for %+v", i, bc)
		}
	}
}
