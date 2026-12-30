//go:build linux

package main

import (
	"testing"

	"paqet/internal/firewall"
	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
)

func TestResolveGuardTargets_SingleAndSplitNIC(t *testing.T) {
	cfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "ir02",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeDual,
			PeerIPv4:   "198.51.100.10",
			PeerIPv6:   "2001:db8:1::10",
			TunnelPort: 9443,
		},
	}

	t.Run("single_nic_dual_stack", func(t *testing.T) {
		snap := netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4:          &netdisc.FamilyInfo{InterfaceName: "eth0"},
			IPv6:          &netdisc.FamilyInfo{InterfaceName: "eth0"},
		}
		targets := resolveGuardTargets(cfg, snap)
		if len(targets) != 1 || targets[0].Interface != "eth0" || !targets[0].EnableIPv4 || !targets[0].EnableIPv6 {
			t.Fatalf("unexpected single-NIC targets: %+v", targets)
		}
	})

	t.Run("split_nic_dual_stack", func(t *testing.T) {
		snap := netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4:          &netdisc.FamilyInfo{InterfaceName: "eth0"},
			IPv6:          &netdisc.FamilyInfo{InterfaceName: "eth1"},
		}
		targets := resolveGuardTargets(cfg, snap)
		if len(targets) != 2 {
			t.Fatalf("expected 2 split-NIC targets, got %+v", targets)
		}
		if targets[0].Interface != "eth0" || !targets[0].EnableIPv4 || targets[0].EnableIPv6 {
			t.Fatalf("unexpected v4 target: %+v", targets[0])
		}
		if targets[1].Interface != "eth1" || targets[1].EnableIPv4 || !targets[1].EnableIPv6 {
			t.Fatalf("unexpected v6 target: %+v", targets[1])
		}
	})
}

func TestSnapshotProvider_ExposesFirewallBackend(t *testing.T) {
	cfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "ir02",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeIPv4,
			PeerIPv4:   "198.51.100.10",
			TunnelPort: 9443,
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileBalanced,
		},
	}

	for _, want := range []string{
		firewall.ActiveBackendEBPFTCX,
		firewall.ActiveBackendNFTables,
		firewall.ActiveBackendDisabled,
	} {
		provider := buildSnapshotProviderWithFirewall(cfg, nil, nil, nil, nil, func() string { return want })
		got := provider.Snapshot().FirewallBackend
		if got != want {
			t.Fatalf("Snapshot().FirewallBackend = %q, want %q", got, want)
		}
	}
}
