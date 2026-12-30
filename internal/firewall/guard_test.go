package firewall

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/ebpf"
)

type fakeEBPFGuard struct {
	iface  string
	cfg    ebpf.GuardConfig
	closed atomic.Int32
}

func (f *fakeEBPFGuard) Close() error {
	f.closed.Add(1)
	return nil
}

func TestActivateGuard_AutoPrefersEBPFAndNotrack(t *testing.T) {
	cfg := baseConfig(irconfig.RoleIran, "edge-eu", irconfig.ModeDual)
	cfg.Network.IPv6RotationCIDR = "2001:db8:1::/64"
	cfg.Firewall.Backend = irconfig.FirewallBackendAuto

	var attached []*fakeEBPFGuard
	tableExists := false
	mr := &mockRunner{
		bins: map[string]string{"nft": "/usr/sbin/nft"},
		runFn: func(call recordedCall) (string, string, error) {
			if len(call.args) >= 2 && call.args[0] == "list" {
				if !tableExists {
					return "", "Error: No such file or directory", errors.New("exit status 1")
				}
				return "table inet paqet_ir_edge-eu {}", "", nil
			}
			if len(call.args) == 2 && call.args[0] == "-f" {
				tableExists = true
				return "", "", nil
			}
			if len(call.args) >= 2 && call.args[0] == "delete" {
				tableExists = false
				return "", "", nil
			}
			return "", "", nil
		},
	}

	mgr := NewManagerWithTCX(mr, func(iface string, gcfg ebpf.GuardConfig) (EBPFGuard, error) {
		fg := &fakeEBPFGuard{iface: iface, cfg: gcfg}
		attached = append(attached, fg)
		return fg, nil
	})

	guard, err := mgr.ActivateGuard(context.Background(), cfg, []GuardTarget{
		{Interface: "eth0", EnableIPv4: true, EnableIPv6: true},
	})
	if err != nil {
		t.Fatalf("ActivateGuard(auto) error: %v", err)
	}
	if guard.Backend() != ActiveBackendEBPFTCX {
		t.Fatalf("Backend() = %q, want %q", guard.Backend(), ActiveBackendEBPFTCX)
	}
	if guard.FallbackReason() != "" {
		t.Fatalf("unexpected fallback reason: %q", guard.FallbackReason())
	}
	if !guard.NotrackApplied() {
		t.Fatal("expected best-effort nftables raw notrack to be applied")
	}
	if len(attached) != 1 || attached[0].iface != "eth0" {
		t.Fatalf("expected 1 eBPF guard on eth0, got %+v", attached)
	}
	if attached[0].cfg.TunnelPort != 9443 || !attached[0].cfg.EnableIPv4 || !attached[0].cfg.EnableIPv6 {
		t.Fatalf("unexpected eBPF GuardConfig: %+v", attached[0].cfg)
	}

	// Verify nftables received NOTRACK-only rules (no rst_drop chain since eBPF handles RSTs).
	foundNotrackApply := false
	for _, c := range mr.calls {
		if c.name == "nft" && len(c.args) == 2 && c.args[0] == "-f" {
			foundNotrackApply = true
			if !strings.Contains(c.stdin, "notrack") {
				t.Fatalf("expected notrack in nft stdin:\n%s", c.stdin)
			}
			if strings.Contains(c.stdin, "rst_drop") {
				t.Fatalf("expected eBPF mode not to emit redundant rst_drop chain:\n%s", c.stdin)
			}
			if strings.Contains(strings.ToLower(c.stdin), "flush ruleset") {
				t.Fatalf("unsafe global flush ruleset in notrack rules:\n%s", c.stdin)
			}
		}
	}
	if !foundNotrackApply {
		t.Fatal("expected nft -f - call for best-effort notrack")
	}

	// Close must detach eBPF link and clean up the runtime-owned notrack table idempotently.
	if err := guard.Close(context.Background()); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if err := guard.Close(context.Background()); err != nil {
		t.Fatalf("second Close error: %v", err)
	}
	if attached[0].closed.Load() != 1 {
		t.Fatalf("expected eBPF guard Close called once, got %d", attached[0].closed.Load())
	}
	if tableExists {
		t.Fatal("expected runtime-owned notrack table to be deleted on Close")
	}
}

func TestActivateGuard_AutoFallsBackToNFTablesOnEBPFError(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ebpfErr error
	}{
		{"ENOSYS_old_kernel", syscall.ENOSYS},
		{"EPERM_unprivileged", syscall.EPERM},
		{"EOPNOTSUPP_nic", syscall.EOPNOTSUPP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseConfig(irconfig.RoleKharej, "edge-us", irconfig.ModeDual)
			cfg.Firewall.Backend = irconfig.FirewallBackendAuto

			mr := &mockRunner{
				bins: map[string]string{"nft": "/usr/sbin/nft"},
			}
			mgr := NewManagerWithTCX(mr, func(string, ebpf.GuardConfig) (EBPFGuard, error) {
				return nil, tc.ebpfErr
			})

			guard, err := mgr.ActivateGuard(context.Background(), cfg, []GuardTarget{
				{Interface: "eth0", EnableIPv4: true, EnableIPv6: true},
			})
			if err != nil {
				t.Fatalf("ActivateGuard(auto) should fall back cleanly, got error: %v", err)
			}
			if guard.Backend() != ActiveBackendNFTables {
				t.Fatalf("Backend() = %q, want %q", guard.Backend(), ActiveBackendNFTables)
			}
			if guard.FallbackReason() == "" {
				t.Fatal("expected non-empty FallbackReason after eBPF failure")
			}
			if len(mr.calls) != 1 || mr.calls[0].name != "nft" || !strings.Contains(mr.calls[0].stdin, "chain rst_drop") {
				t.Fatalf("expected full nftables fallback with rst_drop, got calls: %+v", mr.calls)
			}
		})
	}
}

func TestActivateGuard_AutoSplitNICPartialAttachCleanup(t *testing.T) {
	cfg := baseConfig(irconfig.RoleIran, "edge-split", irconfig.ModeDual)
	cfg.Firewall.Backend = irconfig.FirewallBackendAuto

	var firstGuard *fakeEBPFGuard
	callNum := 0
	mr := &mockRunner{
		bins: map[string]string{"nft": "/usr/sbin/nft"},
	}
	mgr := NewManagerWithTCX(mr, func(iface string, gcfg ebpf.GuardConfig) (EBPFGuard, error) {
		callNum++
		if callNum == 1 {
			firstGuard = &fakeEBPFGuard{iface: iface, cfg: gcfg}
			return firstGuard, nil
		}
		return nil, syscall.EOPNOTSUPP
	})

	guard, err := mgr.ActivateGuard(context.Background(), cfg, []GuardTarget{
		{Interface: "eth0", EnableIPv4: true},
		{Interface: "eth1", EnableIPv6: true},
	})
	if err != nil {
		t.Fatalf("expected clean fallback on split-NIC partial eBPF failure, got: %v", err)
	}
	if firstGuard == nil || firstGuard.closed.Load() != 1 {
		t.Fatal("expected first attached eBPF guard to be closed immediately on second NIC failure (no FD leak)")
	}
	if guard.Backend() != ActiveBackendNFTables {
		t.Fatalf("Backend() = %q, want %q", guard.Backend(), ActiveBackendNFTables)
	}
}

func TestActivateGuard_ExplicitEBPFAndNFTablesModes(t *testing.T) {
	t.Run("ebpf_required_fails_loudly", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleIran, "edge-eu", irconfig.ModeIPv4)
		cfg.Firewall.Backend = irconfig.FirewallBackendEBPF

		mr := &mockRunner{bins: map[string]string{"nft": "/usr/sbin/nft"}}
		mgr := NewManagerWithTCX(mr, func(string, ebpf.GuardConfig) (EBPFGuard, error) {
			return nil, syscall.EPERM
		})

		if _, err := mgr.ActivateGuard(context.Background(), cfg, []GuardTarget{
			{Interface: "eth0", EnableIPv4: true},
		}); err == nil {
			t.Fatal("expected error when firewall.backend=ebpf and attach fails")
		}
		if len(mr.calls) != 0 {
			t.Fatalf("firewall.backend=ebpf must NOT fall back to nftables, got calls: %+v", mr.calls)
		}
	})

	t.Run("nftables_only_skips_ebpf", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleKharej, "edge-us", irconfig.ModeIPv6)
		cfg.Firewall.Backend = irconfig.FirewallBackendNFTables

		ebpfCalled := false
		mr := &mockRunner{bins: map[string]string{"nft": "/usr/sbin/nft"}}
		mgr := NewManagerWithTCX(mr, func(string, ebpf.GuardConfig) (EBPFGuard, error) {
			ebpfCalled = true
			return &fakeEBPFGuard{}, nil
		})

		guard, err := mgr.ActivateGuard(context.Background(), cfg, []GuardTarget{
			{Interface: "eth0", EnableIPv6: true},
		})
		if err != nil {
			t.Fatalf("ActivateGuard(nftables) error: %v", err)
		}
		if ebpfCalled {
			t.Fatal("firewall.backend=nftables must NOT invoke eBPF attacher")
		}
		if guard.Backend() != ActiveBackendNFTables {
			t.Fatalf("Backend() = %q, want %q", guard.Backend(), ActiveBackendNFTables)
		}
	})
}
