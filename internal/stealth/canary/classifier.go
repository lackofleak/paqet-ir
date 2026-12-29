package canary

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"paqet/internal/irconfig"
)

// Config defines the scope used to identify kernel-leaked outbound TCP RST packets.
type Config struct {
	Instance         string
	Role             string // "iran" or "kharej"
	TunnelPort       uint16
	PeerIPv4         netip.Addr
	PeerIPv6         netip.Addr
	IPv6RotationCIDR netip.Prefix
	// IgnoreSelfRST optionally suppresses RSTs known to have been explicitly transmitted
	// by our own raw TX handle (normally nil/false because paqet-ir TX uses FIN, never RST).
	IgnoreSelfRST func(src, dst netip.AddrPort, seq uint32) bool
}

// ConfigFromIRConfig converts a validated irconfig.Config into a canary.Config.
func ConfigFromIRConfig(cfg *irconfig.Config) Config {
	if cfg == nil {
		return Config{}
	}
	c := Config{
		Instance:   cfg.Instance,
		Role:       cfg.Role,
		TunnelPort: cfg.Network.TunnelPort,
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(cfg.Network.PeerIPv4)); err == nil && a.Is4() {
		c.PeerIPv4 = a
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(cfg.Network.PeerIPv6)); err == nil && a.Is6() && !a.Is4In6() {
		c.PeerIPv6 = a
	}
	if p, err := netip.ParsePrefix(strings.TrimSpace(cfg.Network.IPv6RotationCIDR)); err == nil && p.Addr().Is6() {
		c.IPv6RotationCIDR = p.Masked()
	}
	return c
}

// LeakEvent describes a single kernel-leaked outbound TCP RST packet detected on the wire.
type LeakEvent struct {
	Timestamp  time.Time
	Src        netip.AddrPort
	Dst        netip.AddrPort
	IsIPv6     bool
	Seq        uint32
	Diagnostic string
}

// ClassifyOutboundPacket inspects a raw outbound Ethernet frame (IPv4 or IPv6 + TCP)
// and reports whether it is a kernel-leaked TCP RST matching the configured tunnel scope.
func ClassifyOutboundPacket(frame []byte, cfg Config) (LeakEvent, bool) {
	var (
		eth     layers.Ethernet
		ip4     layers.IPv4
		ip6     layers.IPv6
		tcp     layers.TCP
		decoded = make([]gopacket.LayerType, 0, 4)
	)
	parser := gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &ip4, &ip6, &tcp)
	parser.IgnoreUnsupported = true
	if err := parser.DecodeLayers(frame, &decoded); err != nil {
		return LeakEvent{}, false
	}

	var (
		hasIP  bool
		hasTCP bool
		isV6   bool
		srcIP  netip.Addr
		dstIP  netip.Addr
	)
	for _, lt := range decoded {
		switch lt {
		case layers.LayerTypeIPv4:
			s, ok1 := netip.AddrFromSlice(ip4.SrcIP)
			d, ok2 := netip.AddrFromSlice(ip4.DstIP)
			if !ok1 || !ok2 {
				return LeakEvent{}, false
			}
			srcIP = s.Unmap()
			dstIP = d.Unmap()
			isV6 = false
			hasIP = true
		case layers.LayerTypeIPv6:
			s, ok1 := netip.AddrFromSlice(ip6.SrcIP)
			d, ok2 := netip.AddrFromSlice(ip6.DstIP)
			if !ok1 || !ok2 {
				return LeakEvent{}, false
			}
			srcIP = s.Unmap()
			dstIP = d.Unmap()
			isV6 = true
			hasIP = true
		case layers.LayerTypeTCP:
			hasTCP = true
		}
	}

	if !hasIP || !hasTCP || !tcp.RST {
		return LeakEvent{}, false
	}

	srcPort := uint16(tcp.SrcPort)
	dstPort := uint16(tcp.DstPort)

	// Directional port check matching bpf.BuildCanaryFilter:
	// - kharej kernel leaks RST with sport == tunnel_port toward Iran peer.
	// - iran kernel leaks RST with dport == tunnel_port toward Kharej peer.
	switch cfg.Role {
	case irconfig.RoleKharej:
		if srcPort != cfg.TunnelPort {
			return LeakEvent{}, false
		}
	case irconfig.RoleIran:
		if dstPort != cfg.TunnelPort {
			return LeakEvent{}, false
		}
	default:
		return LeakEvent{}, false
	}

	// Destination peer IP scope check.
	if !isV6 {
		if !cfg.PeerIPv4.IsValid() || dstIP != cfg.PeerIPv4.Unmap() {
			return LeakEvent{}, false
		}
	} else {
		matchedV6 := cfg.PeerIPv6.IsValid() && dstIP == cfg.PeerIPv6.Unmap()
		if !matchedV6 && cfg.Role == irconfig.RoleKharej && cfg.IPv6RotationCIDR.IsValid() && cfg.IPv6RotationCIDR.Contains(dstIP) {
			matchedV6 = true
		}
		if !matchedV6 {
			return LeakEvent{}, false
		}
	}

	srcAP := netip.AddrPortFrom(srcIP, srcPort)
	dstAP := netip.AddrPortFrom(dstIP, dstPort)
	if cfg.IgnoreSelfRST != nil && cfg.IgnoreSelfRST(srcAP, dstAP, tcp.Seq) {
		return LeakEvent{}, false
	}

	ev := LeakEvent{
		Timestamp:  time.Now(),
		Src:        srcAP,
		Dst:        dstAP,
		IsIPv6:     isV6,
		Seq:        tcp.Seq,
		Diagnostic: FormatDiagnostic(cfg, srcAP, dstAP),
	}
	return ev, true
}

// FormatDiagnostic produces an actionable nftables diagnostic when a kernel RST leaks.
func FormatDiagnostic(cfg Config, src, dst netip.AddrPort) string {
	table := "paqet_ir"
	if strings.TrimSpace(cfg.Instance) != "" {
		table = "paqet_ir_" + cfg.Instance
	}
	portDir := "dport"
	if cfg.Role == irconfig.RoleKharej {
		portDir = "sport"
	}
	return fmt.Sprintf(
		"RST-LEAK CANARY TRIGGERED: Linux kernel emitted outbound TCP RST (%s -> %s) on tunnel_port %d; "+
			"verify nftables table `inet %s` has `notrack` (raw prerouting/output) AND `tcp %s %d tcp flags & (rst) == rst drop` "+
			"(or equivalent iptables/ip6tables NOTRACK + RST DROP rules) to preserve stealth.",
		src, dst, cfg.TunnelPort, table, portDir, cfg.TunnelPort,
	)
}

// Monitor tracks continuous outbound TCP RST leaks and provides fail-closed notifications.
type Monitor struct {
	cfg     Config
	onLeak  func(LeakEvent)
	leaksCh chan LeakEvent

	leakedCount atomic.Uint64
	lastLeakNs  atomic.Int64

	stopMu   sync.Mutex
	stopFn   func() error
	stopped  bool
}

// NewMonitor creates a Monitor instance (used directly by unit tests or wrapped by Linux pcap Start).
func NewMonitor(cfg Config, onLeak func(LeakEvent)) *Monitor {
	return &Monitor{
		cfg:     cfg,
		onLeak:  onLeak,
		leaksCh: make(chan LeakEvent, 16),
	}
}

// ProcessPacket inspects one raw outbound Ethernet frame and records/signals any leaked RST.
func (m *Monitor) ProcessPacket(frame []byte) bool {
	ev, leaked := ClassifyOutboundPacket(frame, m.cfg)
	if !leaked {
		return false
	}
	m.leakedCount.Add(1)
	m.lastLeakNs.Store(ev.Timestamp.UnixNano())

	select {
	case m.leaksCh <- ev:
	default:
	}

	if m.onLeak != nil {
		m.onLeak(ev)
	}
	return true
}

// LeakedCount returns the total number of kernel-leaked TCP RST packets observed.
func (m *Monitor) LeakedCount() uint64 {
	return m.leakedCount.Load()
}

// LastLeak returns the timestamp of the most recent kernel-leaked RST (zero time if none).
func (m *Monitor) LastLeak() time.Time {
	ns := m.lastLeakNs.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// Leaks returns a read-only channel receiving LeakEvents for fail-closed handling.
func (m *Monitor) Leaks() <-chan LeakEvent {
	return m.leaksCh
}

// Close stops any active background capture handle.
func (m *Monitor) Close() error {
	m.stopMu.Lock()
	if m.stopped {
		m.stopMu.Unlock()
		return nil
	}
	m.stopped = true
	fn := m.stopFn
	m.stopMu.Unlock()

	if fn != nil {
		return fn()
	}
	return nil
}
