package canary

import (
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"paqet/internal/irconfig"
)

func buildTestFrame(t *testing.T, src, dst netip.AddrPort, rst, fin, syn, ack bool, seq uint32) []byte {
	t.Helper()
	eth := layers.Ethernet{
		SrcMAC: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
	}
	tcp := layers.TCP{
		SrcPort: layers.TCPPort(src.Port()),
		DstPort: layers.TCPPort(dst.Port()),
		Seq:     seq,
		RST:     rst,
		FIN:     fin,
		SYN:     syn,
		ACK:     ack,
	}

	var ipLayer gopacket.SerializableLayer
	if src.Addr().Is4() {
		ip4 := layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    net.IP(src.Addr().AsSlice()),
			DstIP:    net.IP(dst.Addr().AsSlice()),
		}
		if err := tcp.SetNetworkLayerForChecksum(&ip4); err != nil {
			t.Fatal(err)
		}
		eth.EthernetType = layers.EthernetTypeIPv4
		ipLayer = &ip4
	} else {
		ip6 := layers.IPv6{
			Version:    6,
			HopLimit:   64,
			NextHeader: layers.IPProtocolTCP,
			SrcIP:      net.IP(src.Addr().AsSlice()),
			DstIP:      net.IP(dst.Addr().AsSlice()),
		}
		if err := tcp.SetNetworkLayerForChecksum(&ip6); err != nil {
			t.Fatal(err)
		}
		eth.EthernetType = layers.EthernetTypeIPv6
		ipLayer = &ip6
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &eth, ipLayer, &tcp); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func TestCanary_ClassifyIPv4AndIPv6Leaks(t *testing.T) {
	kharejCfg := Config{
		Instance:         "edge1",
		Role:             irconfig.RoleKharej,
		TunnelPort:       8443,
		PeerIPv4:         netip.MustParseAddr("198.51.100.10"),
		PeerIPv6:         netip.MustParseAddr("2001:db8:1::10"),
		IPv6RotationCIDR: netip.MustParsePrefix("2001:db8:2::/64"),
	}

	var callbackCount atomic.Int32
	mon := NewMonitor(kharejCfg, func(_ LeakEvent) {
		callbackCount.Add(1)
	})
	defer mon.Close()

	// 1. Non-RST packets (FIN+ACK, SYN+ACK) must NEVER trigger canary.
	finFrame := buildTestFrame(t,
		netip.MustParseAddrPort("203.0.113.5:8443"),
		netip.MustParseAddrPort("198.51.100.10:51000"),
		false, true, false, true, 100,
	)
	if mon.ProcessPacket(finFrame) {
		t.Fatalf("FIN+ACK should not trigger RST canary")
	}

	// 2. RST on unrelated port (e.g., Caddy 443) must NOT trigger canary.
	otherPortRST := buildTestFrame(t,
		netip.MustParseAddrPort("203.0.113.5:443"),
		netip.MustParseAddrPort("198.51.100.10:51000"),
		true, false, false, false, 101,
	)
	if mon.ProcessPacket(otherPortRST) {
		t.Fatalf("RST on non-tunnel port must not trigger canary")
	}

	// 3. RST to unrelated peer IP must NOT trigger canary.
	otherPeerRST := buildTestFrame(t,
		netip.MustParseAddrPort("203.0.113.5:8443"),
		netip.MustParseAddrPort("192.0.2.99:51000"),
		true, false, false, false, 102,
	)
	if mon.ProcessPacket(otherPeerRST) {
		t.Fatalf("RST to unrelated peer IP must not trigger canary")
	}

	// 4. Kernel-leaked IPv4 RST matching Kharej sport=8443 -> PeerIPv4 MUST trigger!
	v4Leak := buildTestFrame(t,
		netip.MustParseAddrPort("203.0.113.5:8443"),
		netip.MustParseAddrPort("198.51.100.10:51000"),
		true, false, false, true, 200,
	)
	if !mon.ProcessPacket(v4Leak) {
		t.Fatalf("expected IPv4 kernel RST leak to trigger canary")
	}
	ev4 := <-mon.Leaks()
	if ev4.IsIPv6 || ev4.Seq != 200 {
		t.Fatalf("unexpected IPv4 LeakEvent: %+v", ev4)
	}
	if !strings.Contains(ev4.Diagnostic, "inet paqet_ir_edge1") || !strings.Contains(ev4.Diagnostic, "sport 8443") {
		t.Fatalf("expected actionable nftables diagnostic, got: %s", ev4.Diagnostic)
	}

	// 5. Kernel-leaked IPv6 RST targeting Kharej IPv6 /64 rotation CIDR MUST trigger!
	v6RotLeak := buildTestFrame(t,
		netip.MustParseAddrPort("[2001:db8:9::5]:8443"),
		netip.MustParseAddrPort("[2001:db8:2::abcd:1234]:55555"),
		true, false, false, false, 300,
	)
	if !mon.ProcessPacket(v6RotLeak) {
		t.Fatalf("expected IPv6 rotation subnet RST leak to trigger canary")
	}
	ev6 := <-mon.Leaks()
	if !ev6.IsIPv6 || ev6.Seq != 300 {
		t.Fatalf("unexpected IPv6 LeakEvent: %+v", ev6)
	}

	if mon.LeakedCount() != 2 || mon.LastLeak().IsZero() || callbackCount.Load() != 2 {
		t.Fatalf("unexpected monitor state: count=%d last=%v cb=%d", mon.LeakedCount(), mon.LastLeak(), callbackCount.Load())
	}
}

func TestCanary_IranRoleAndSelfRSTExclusion(t *testing.T) {
	iranCfg := Config{
		Instance:   "iran1",
		Role:       irconfig.RoleIran,
		TunnelPort: 443,
		PeerIPv4:   netip.MustParseAddr("203.0.113.50"),
		PeerIPv6:   netip.MustParseAddr("2001:db8:ff::50"),
		IgnoreSelfRST: func(_, _ netip.AddrPort, seq uint32) bool {
			return seq == 9999
		},
	}

	// Self-sent RST (excluded by IgnoreSelfRST) must be ignored.
	selfRST := buildTestFrame(t,
		netip.MustParseAddrPort("198.51.100.7:41234"),
		netip.MustParseAddrPort("203.0.113.50:443"),
		true, false, false, false, 9999,
	)
	if _, leaked := ClassifyOutboundPacket(selfRST, iranCfg); leaked {
		t.Fatalf("IgnoreSelfRST should suppress self-sent RST")
	}

	// Kernel-leaked IPv6 RST on Iran (dport == tunnel_port -> PeerIPv6) must trigger.
	v6Leak := buildTestFrame(t,
		netip.MustParseAddrPort("[2001:db8:1::7]:41234"),
		netip.MustParseAddrPort("[2001:db8:ff::50]:443"),
		true, false, false, false, 777,
	)
	ev, leaked := ClassifyOutboundPacket(v6Leak, iranCfg)
	if !leaked {
		t.Fatalf("expected Iran IPv6 RST leak to trigger")
	}
	if !strings.Contains(ev.Diagnostic, "dport 443") || !strings.Contains(ev.Diagnostic, "inet paqet_ir_iran1") {
		t.Fatalf("unexpected Iran diagnostic: %s", ev.Diagnostic)
	}
}
