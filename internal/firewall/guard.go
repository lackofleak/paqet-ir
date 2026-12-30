package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/ebpf"
)

const (
	// ActiveBackendEBPFTCX indicates the pure-Go eBPF TCX egress guard is active.
	ActiveBackendEBPFTCX = "ebpf_tcx"
	// ActiveBackendNFTables indicates isolated nftables (or iptables fallback) is active.
	ActiveBackendNFTables = "nftables"
	// ActiveBackendDisabled indicates no runtime firewall guard is active.
	ActiveBackendDisabled = "disabled"
)

// EBPFGuard is the lifecycle handle for an attached eBPF TCX egress guard.
type EBPFGuard interface {
	Close() error
}

// TCXAttachFunc attaches a pure-Go eBPF TCX egress guard to ifaceName.
type TCXAttachFunc func(ifaceName string, cfg ebpf.GuardConfig) (EBPFGuard, error)

func defaultAttachTCX(ifaceName string, cfg ebpf.GuardConfig) (EBPFGuard, error) {
	return ebpf.AttachTCX(ifaceName, cfg)
}

// NewManagerWithTCX creates a Manager with injectable CommandRunner and TCXAttachFunc
// so eBPF attachment and automatic fallback paths can be tested deterministically.
func NewManagerWithTCX(runner CommandRunner, attachTCX TCXAttachFunc) *Manager {
	m := NewManager(runner)
	if attachTCX != nil {
		m.attachTCX = attachTCX
	}
	return m
}

// GuardTarget identifies a network interface and address families to guard with eBPF TCX egress.
type GuardTarget struct {
	Interface  string
	EnableIPv4 bool
	EnableIPv6 bool
}

// ActiveGuard represents the runtime-activated kernel RST suppression backend.
// Call Close on shutdown to detach eBPF TCX links and clean up any runtime-applied rules.
type ActiveGuard struct {
	backend        string
	fallbackReason string
	notrackApplied bool

	mu           sync.Mutex
	closed       bool
	ebpfGuards   []EBPFGuard
	removeOnExit bool
	mgr          *Manager
	cfg          *irconfig.Config
}

// Backend returns the active runtime firewall backend:
// "ebpf_tcx", "nftables", or "disabled".
func (g *ActiveGuard) Backend() string {
	if g == nil || g.backend == "" {
		return ActiveBackendDisabled
	}
	return g.backend
}

// FallbackReason returns the eBPF error string when firewall.backend="auto"
// fell back to nftables, or "" if no fallback occurred.
func (g *ActiveGuard) FallbackReason() string {
	if g == nil {
		return ""
	}
	return g.fallbackReason
}

// NotrackApplied reports whether isolated nftables raw notrack rules were applied
// alongside the eBPF TCX egress guard.
func (g *ActiveGuard) NotrackApplied() bool {
	if g == nil {
		return false
	}
	return g.notrackApplied
}

// Close detaches all eBPF TCX egress links and removes any nftables/iptables rules
// owned by this ActiveGuard. Safe to call multiple times or on a nil receiver.
func (g *ActiveGuard) Close(ctx context.Context) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	guards := g.ebpfGuards
	g.ebpfGuards = nil
	removeOnExit := g.removeOnExit
	mgr := g.mgr
	cfg := g.cfg
	g.mu.Unlock()

	var errs []error
	for _, eg := range guards {
		if eg != nil {
			if err := eg.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if removeOnExit && mgr != nil && cfg != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if err := mgr.Remove(ctx, cfg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// BuildEBPFGuardConfig derives a strictly peer- and port-scoped eBPF TCX egress
// GuardConfig from an irconfig.Config and per-NIC GuardTarget.
func BuildEBPFGuardConfig(cfg *irconfig.Config, target GuardTarget) (ebpf.GuardConfig, error) {
	spec, err := buildRuleSpec(cfg)
	if err != nil {
		return ebpf.GuardConfig{}, err
	}

	enableV4 := target.EnableIPv4 && len(spec.v4Peers) > 0
	enableV6 := target.EnableIPv6 && len(spec.v6Peers) > 0
	if !target.EnableIPv4 && !target.EnableIPv6 {
		enableV4 = len(spec.v4Peers) > 0
		enableV6 = len(spec.v6Peers) > 0
	}
	if !enableV4 && !enableV6 {
		return ebpf.GuardConfig{}, fmt.Errorf("firewall: guard target %q has no enabled address families", target.Interface)
	}

	out := ebpf.GuardConfig{
		TunnelPort: spec.port,
		SocketMark: ebpf.DefaultTunnelSocketMark,
		EnableIPv4: enableV4,
		EnableIPv6: enableV6,
	}

	if enableV4 {
		addr, err := netip.ParseAddr(spec.v4Peers[0])
		if err != nil {
			return ebpf.GuardConfig{}, fmt.Errorf("firewall: parse peer_ipv4 %q: %w", spec.v4Peers[0], err)
		}
		out.PeerIPv4 = addr
	}

	if enableV6 {
		for _, raw := range spec.v6Peers {
			if strings.Contains(raw, "/") {
				pfx, err := netip.ParsePrefix(raw)
				if err != nil {
					return ebpf.GuardConfig{}, fmt.Errorf("firewall: parse ipv6 prefix %q: %w", raw, err)
				}
				out.PeerIPv6 = append(out.PeerIPv6, pfx.Masked())
			} else {
				addr, err := netip.ParseAddr(raw)
				if err != nil {
					return ebpf.GuardConfig{}, fmt.Errorf("firewall: parse peer_ipv6 %q: %w", raw, err)
				}
				out.PeerIPv6 = append(out.PeerIPv6, netip.PrefixFrom(addr, 128))
			}
		}
	}

	return out, nil
}

// RenderNotrackRules renders an isolated per-instance nftables ruleset containing
// ONLY raw prerouting/output NOTRACK chains (omitting rst_drop when eBPF TCX
// handles outbound kernel RST suppression at TC egress).
func RenderNotrackRules(cfg *irconfig.Config) (string, error) {
	spec, err := buildRuleSpec(cfg)
	if err != nil {
		return "", err
	}

	inPortDir := "dport"
	outPortDir := "sport"
	if spec.role == irconfig.RoleIran {
		inPortDir = "sport"
		outPortDir = "dport"
	}

	portStr := strconv.FormatUint(uint64(spec.port), 10)
	var b strings.Builder

	fmt.Fprintf(&b, "table inet %s {}\n", spec.tableName)
	fmt.Fprintf(&b, "flush table inet %s\n\n", spec.tableName)
	fmt.Fprintf(&b, "table inet %s {\n", spec.tableName)

	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype filter hook prerouting priority raw - 10; policy accept;\n")
	for _, peer := range spec.v4Peers {
		fmt.Fprintf(&b, "\t\tip saddr %s tcp %s %s notrack\n", peer, inPortDir, portStr)
	}
	for _, peer := range spec.v6Peers {
		fmt.Fprintf(&b, "\t\tip6 saddr %s tcp %s %s notrack\n", peer, inPortDir, portStr)
	}
	b.WriteString("\t}\n\n")

	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority raw - 10; policy accept;\n")
	for _, peer := range spec.v4Peers {
		fmt.Fprintf(&b, "\t\tip daddr %s tcp %s %s notrack\n", peer, outPortDir, portStr)
	}
	for _, peer := range spec.v6Peers {
		fmt.Fprintf(&b, "\t\tip6 daddr %s tcp %s %s notrack\n", peer, outPortDir, portStr)
	}
	b.WriteString("\t}\n")
	b.WriteString("}\n")

	return b.String(), nil
}

// ActivateGuard activates the configured firewall backend ("auto", "ebpf", or "nftables")
// using the default Manager.
func ActivateGuard(ctx context.Context, cfg *irconfig.Config, targets []GuardTarget) (*ActiveGuard, error) {
	return defaultManager.ActivateGuard(ctx, cfg, targets)
}

// ActivateGuard activates the configured firewall backend:
//   - "auto" (default): attempts pure-Go eBPF TCX egress guard first (plus best-effort
//     nftables raw notrack); on ANY kernel/permission/NIC failure, cleans up partial links
//     and automatically falls back to existing isolated nftables (or iptables).
//   - "ebpf": requires pure-Go eBPF TCX egress guard; fails loudly if unavailable.
//   - "nftables": applies existing isolated nftables (or iptables fallback) only.
func (m *Manager) ActivateGuard(ctx context.Context, cfg *irconfig.Config, targets []GuardTarget) (*ActiveGuard, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	spec, err := buildRuleSpec(cfg)
	if err != nil {
		return nil, err
	}

	mode := cfg.Firewall.EffectiveBackend()
	switch mode {
	case irconfig.FirewallBackendNFTables:
		if err := m.Apply(ctx, cfg); err != nil {
			return nil, err
		}
		return &ActiveGuard{
			backend:      ActiveBackendNFTables,
			removeOnExit: true,
			mgr:          m,
			cfg:          cfg,
		}, nil

	case irconfig.FirewallBackendEBPF:
		guards, err := m.attachAllEBPF(cfg, targets)
		if err != nil {
			return nil, fmt.Errorf("firewall: eBPF TCX egress guard required (firewall.backend=%q) but failed: %w", mode, err)
		}
		notrackApplied, notrackOwned := m.tryApplyNotrack(ctx, cfg, spec.tableName)
		return &ActiveGuard{
			backend:        ActiveBackendEBPFTCX,
			notrackApplied: notrackApplied,
			ebpfGuards:     guards,
			removeOnExit:   notrackOwned,
			mgr:            m,
			cfg:            cfg,
		}, nil

	case irconfig.FirewallBackendAuto:
		guards, ebpfErr := m.attachAllEBPF(cfg, targets)
		if ebpfErr == nil {
			notrackApplied, notrackOwned := m.tryApplyNotrack(ctx, cfg, spec.tableName)
			return &ActiveGuard{
				backend:        ActiveBackendEBPFTCX,
				notrackApplied: notrackApplied,
				ebpfGuards:     guards,
				removeOnExit:   notrackOwned,
				mgr:            m,
				cfg:            cfg,
			}, nil
		}

		// Seamless automatic fallback to isolated nftables (or iptables).
		if nftErr := m.Apply(ctx, cfg); nftErr != nil {
			return nil, fmt.Errorf("firewall: eBPF TCX egress failed (%v) and nftables fallback failed: %w", ebpfErr, nftErr)
		}
		return &ActiveGuard{
			backend:        ActiveBackendNFTables,
			fallbackReason: ebpfErr.Error(),
			removeOnExit:   true,
			mgr:            m,
			cfg:            cfg,
		}, nil

	default:
		return nil, fmt.Errorf("firewall: unsupported firewall.backend %q", cfg.Firewall.Backend)
	}
}

func (m *Manager) attachAllEBPF(cfg *irconfig.Config, targets []GuardTarget) ([]EBPFGuard, error) {
	if m.attachTCX == nil {
		return nil, errors.New("ebpf TCX attacher is nil")
	}
	if len(targets) == 0 {
		return nil, errors.New("no target network interfaces discovered for eBPF TCX egress guard")
	}

	guards := make([]EBPFGuard, 0, len(targets))
	for _, target := range targets {
		iface := strings.TrimSpace(target.Interface)
		if iface == "" {
			closeAllGuards(guards)
			return nil, errors.New("empty target interface name for eBPF TCX egress guard")
		}
		gcfg, err := BuildEBPFGuardConfig(cfg, target)
		if err != nil {
			closeAllGuards(guards)
			return nil, err
		}
		g, err := m.attachTCX(iface, gcfg)
		if err != nil {
			closeAllGuards(guards)
			return nil, fmt.Errorf("attach on %q: %w", iface, err)
		}
		guards = append(guards, g)
	}
	return guards, nil
}

func closeAllGuards(guards []EBPFGuard) {
	for _, g := range guards {
		if g != nil {
			_ = g.Close()
		}
	}
}

// tryApplyNotrack applies isolated nftables raw NOTRACK rules on a best-effort basis
// when eBPF TCX is active, without overwriting an already-loaded per-instance nftables table.
func (m *Manager) tryApplyNotrack(ctx context.Context, cfg *irconfig.Config, tableName string) (applied bool, owned bool) {
	if _, err := m.runner.LookPath("nft"); err != nil {
		return false, false
	}
	// If an isolated table already exists (e.g. pre-applied via `paqet-ir fw apply`),
	// preserve it untouched so we neither drop existing rules nor delete them on exit.
	if _, _, err := m.runner.Run(ctx, "", "nft", "list", "table", "inet", tableName); err == nil {
		return true, false
	}
	ruleset, err := RenderNotrackRules(cfg)
	if err != nil {
		return false, false
	}
	if _, _, err := m.runner.Run(ctx, ruleset, "nft", "-f", "-"); err != nil {
		return false, false
	}
	return true, true
}
