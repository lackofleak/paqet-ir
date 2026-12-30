package irconfig

import (
	"strings"
	"testing"
)

func TestFirewallBackendConfig(t *testing.T) {
	t.Run("defaults to auto when omitted", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
		if got := cfg.Firewall.EffectiveBackend(); got != FirewallBackendAuto {
			t.Fatalf("EffectiveBackend() = %q, want %q", got, FirewallBackendAuto)
		}
	})

	t.Run("accepts auto, ebpf, and nftables with normalization", func(t *testing.T) {
		for _, tc := range []struct {
			in   string
			want string
		}{
			{"auto", FirewallBackendAuto},
			{"  EBPF ", FirewallBackendEBPF},
			{"nftables", FirewallBackendNFTables},
		} {
			cfg := validBaseConfig(RoleKharej)
			cfg.Firewall.Backend = tc.in
			cfg.ApplyDefaults()
			if err := cfg.Validate(); err != nil {
				t.Errorf("firewall.backend=%q failed validation: %v", tc.in, err)
			}
			if got := cfg.Firewall.EffectiveBackend(); got != tc.want {
				t.Errorf("EffectiveBackend(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("rejects unknown firewall.backend", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.Firewall.Backend = "xdp_magic"
		cfg.ApplyDefaults()
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "firewall.backend") {
			t.Fatalf("expected firewall.backend validation error, got: %v", err)
		}
	})

	t.Run("strict yaml parse accepts firewall.backend", func(t *testing.T) {
		raw := `
role: iran
instance: ir02
network:
  mode: ipv4
  peer_ipv4: 198.51.100.10
  tunnel_port: 9443
firewall:
  backend: ebpf
stealth:
  sni: tunnel.example.com
  psk: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
transport:
  profile: balanced
`
		cfg, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("Parse failed: %v", err)
		}
		if cfg.Firewall.EffectiveBackend() != FirewallBackendEBPF {
			t.Fatalf("parsed firewall.backend = %q, want %q", cfg.Firewall.EffectiveBackend(), FirewallBackendEBPF)
		}
	})
}
