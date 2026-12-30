package canary

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	if len(frame) < 14 {
		return LeakEvent{}, false
	}

	etherType := binary.BigEndian.Uint16(frame[12:14])
	off := 14
	for (etherType == 0x8100 || etherType == 0x88A8) && off+4 <= len(frame) {
		etherType = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}

	var (
		isV6    bool
		srcIP   netip.Addr
		dstIP   netip.Addr
		tcpData []byte
	)

	switch etherType {
	case 0x0800: // IPv4
		if off+20 > len(frame) {
			return LeakEvent{}, false
		}
		ip := frame[off:]
		if ip[0]>>4 != 4 || ip[9] != 6 {
			return LeakEvent{}, false
		}
		ihl := int(ip[0]&0x0f) * 4
		if ihl < 20 || off+ihl > len(frame) {
			return LeakEvent{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
		if totalLen < ihl {
			return LeakEvent{}, false
		}
		if off+totalLen <= len(frame) {
			tcpData = ip[ihl:totalLen]
		} else {
			// Allow truncated snaplen capture (e.g. 128B canary snaplen) as long as TCP header is present.
			tcpData = ip[ihl:]
		}
		var s4, d4 [4]byte
		copy(s4[:], ip[12:16])
		copy(d4[:], ip[16:20])
		srcIP = netip.AddrFrom4(s4)
		dstIP = netip.AddrFrom4(d4)
		isV6 = false

	case 0x86DD: // IPv6
		if off+40 > len(frame) {
			return LeakEvent{}, false
		}
		ip := frame[off:]
		if ip[0]>>4 != 6 || ip[6] != 6 {
			return LeakEvent{}, false
		}
		var s16, d16 [16]byte
		copy(s16[:], ip[8:24])
		copy(d16[:], ip[24:40])
		srcIP = netip.AddrFrom16(s16).Unmap()
		dstIP = netip.AddrFrom16(d16).Unmap()
		isV6 = true
		tcpData = ip[40:]

	default:
		return LeakEvent{}, false
	}

	if len(tcpData) < 20 {
		return LeakEvent{}, false
	}
	// TCP RST flag is bit 2 (0x04) of byte 13.
	if tcpData[13]&0x04 == 0 {
		return LeakEvent{}, false
	}

	srcPort := binary.BigEndian.Uint16(tcpData[0:2])
	dstPort := binary.BigEndian.Uint16(tcpData[2:4])
	tcpSeq := binary.BigEndian.Uint32(tcpData[4:8])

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
	if cfg.IgnoreSelfRST != nil && cfg.IgnoreSelfRST(srcAP, dstAP, tcpSeq) {
		return LeakEvent{}, false
	}

	ev := LeakEvent{
		Timestamp:  time.Now(),
		Src:        srcAP,
		Dst:        dstAP,
		IsIPv6:     isV6,
		Seq:        tcpSeq,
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
