package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

const (
	// DefaultTunnelSocketMark is the SO_MARK ("PQET" = 0x50514554) stamped on
	// paqet-ir's own AF_PACKET TX socket so the TC egress guard immediately
	// passes our own raw packets (including ttl_poison decoys and custom flags).
	DefaultTunnelSocketMark uint32 = 0x50514554

	// Linux TC classifier action return codes (include/uapi/linux/pkt_cls.h).
	TCActOK   uint32 = 0
	TCActShot uint32 = 2
)

// Kernel UAPI struct __sk_buff and L2/L3/L4 header offsets.
const (
	skbOffsetMark    int16 = 8  // offsetof(struct __sk_buff, mark)
	skbOffsetData    int16 = 76 // offsetof(struct __sk_buff, data)
	skbOffsetDataEnd int16 = 80 // offsetof(struct __sk_buff, data_end)

	ethHdrLen     int32  = 14
	ethOffsetType int16  = 12
	etherTypeIPv4 uint16 = 0x0800
	etherTypeIPv6 uint16 = 0x86DD

	ipv4MinHdrLen   int32  = 20
	ipv4OffsetFrag  int16  = 6
	ipv4OffsetProto int16  = 9
	ipv4OffsetDst   int16  = 16
	ipv4FragOffMask uint16 = 0x1fff

	ipv6HdrLen        int32 = 40
	ipv6OffsetNextHdr int16 = 6
	ipv6OffsetDst     int16 = 24

	ipProtoTCP int32 = 6

	tcpMinHdrLen     int32 = 20
	tcpOffsetSrcPort int16 = 0
	tcpOffsetDstPort int16 = 2
	tcpOffsetFlags   int16 = 13
	tcpFlagRST       int32 = 0x04
)

// GuardConfig configures the pure-Go eBPF TC Egress Zero-RST Guard program.
type GuardConfig struct {
	// TunnelPort is the tunnel TCP port to protect from kernel-generated RSTs (required, 1..65535).
	TunnelPort uint16
	// SocketMark is the skb->mark value exempted from inspection (defaults to DefaultTunnelSocketMark).
	SocketMark uint32
	// EnableIPv4 enables IPv4 TCP RST filtering. If both EnableIPv4 and EnableIPv6 are false,
	// families with configured peers are enabled (or both if no peers are specified).
	EnableIPv4 bool
	// EnableIPv6 enables IPv6 TCP RST filtering.
	EnableIPv6 bool
	// PeerIPv4 optionally restricts IPv4 RST suppression to outbound packets targeting this peer IPv4.
	PeerIPv4 netip.Addr
	// PeerIPv6 optionally restricts IPv6 RST suppression to outbound packets targeting any listed
	// IPv6 peer/prefix (use /128 for a single host or /64 for an IPv6 rotation CIDR).
	PeerIPv6 []netip.Prefix
}

type normalizedGuardConfig struct {
	tunnelPort uint16
	socketMark uint32
	enableIPv4 bool
	enableIPv6 bool
	peerIPv4   netip.Addr
	peerIPv6   []netip.Prefix
}

func normalizeGuardConfig(cfg GuardConfig) (normalizedGuardConfig, error) {
	if cfg.TunnelPort == 0 {
		return normalizedGuardConfig{}, errors.New("ebpf: tunnel_port must be in [1, 65535]")
	}

	mark := cfg.SocketMark
	if mark == 0 {
		mark = DefaultTunnelSocketMark
	}

	enableV4 := cfg.EnableIPv4
	enableV6 := cfg.EnableIPv6
	if !enableV4 && !enableV6 {
		if cfg.PeerIPv4.IsValid() || len(cfg.PeerIPv6) > 0 {
			enableV4 = cfg.PeerIPv4.IsValid()
			enableV6 = len(cfg.PeerIPv6) > 0
		} else {
			enableV4 = true
			enableV6 = true
		}
	}

	var peerV4 netip.Addr
	if cfg.PeerIPv4.IsValid() {
		a := cfg.PeerIPv4.Unmap()
		if !a.Is4() || a.IsUnspecified() || a.IsMulticast() {
			return normalizedGuardConfig{}, fmt.Errorf("ebpf: invalid peer_ipv4 %q", cfg.PeerIPv4)
		}
		if enableV4 {
			peerV4 = a
		}
	}

	var peerV6 []netip.Prefix
	if enableV6 && len(cfg.PeerIPv6) > 0 {
		// Validate and normalize prefixes, deduplicating exact matches.
		normalized := make([]netip.Prefix, 0, len(cfg.PeerIPv6))
		for _, p := range cfg.PeerIPv6 {
			if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() < 1 || p.Bits() > 128 {
				return normalizedGuardConfig{}, fmt.Errorf("ebpf: invalid peer_ipv6 prefix %q", p)
			}
			m := p.Masked()
			if m.Addr().IsUnspecified() || m.Addr().IsMulticast() {
				return normalizedGuardConfig{}, fmt.Errorf("ebpf: invalid peer_ipv6 prefix %q", p)
			}
			dup := false
			for _, existing := range normalized {
				if existing == m {
					dup = true
					break
				}
			}
			if !dup {
				normalized = append(normalized, m)
			}
		}
		// Drop narrower prefixes already covered by a broader configured prefix (e.g. /128 inside /64).
		for _, candidate := range normalized {
			covered := false
			for _, other := range normalized {
				if other != candidate && other.Bits() < candidate.Bits() && other.Contains(candidate.Addr()) {
					covered = true
					break
				}
			}
			if !covered {
				peerV6 = append(peerV6, candidate)
			}
		}
	}

	return normalizedGuardConfig{
		tunnelPort: cfg.TunnelPort,
		socketMark: mark,
		enableIPv4: enableV4,
		enableIPv6: enableV6,
		peerIPv4:   peerV4,
		peerIPv6:   peerV6,
	}, nil
}

// BuildRSTGuardProgram assembles a compact, Linux-verifier-clean pure-Go eBPF SchedCLS
// instruction sequence for TC Egress that:
//  1. Immediately passes (TC_ACT_OK) any packet with skb->mark == SocketMark (paqet-ir's own raw TX).
//  2. Bounds-checks Ethernet, IPv4 (variable IHL) / IPv6, and TCP headers strictly for the verifier.
//  3. Drops (TC_ACT_SHOT) unmarked outbound TCP RST packets matching TunnelPort (and optional peer IPs).
//  4. Passes (TC_ACT_OK) all other traffic (SSH, Docker, non-RST TCP, UDP, ARP, ICMP).
//
// CRITICAL: Attach ONLY on TC Egress (BPF_TCX_EGRESS), never TC Ingress (which runs before AF_PACKET).
func BuildRSTGuardProgram(cfg GuardConfig) (asm.Instructions, error) {
	nc, err := normalizeGuardConfig(cfg)
	if err != nil {
		return nil, err
	}

	const (
		lblPass     = "pass"
		lblDrop     = "drop"
		lblIPv4     = "ipv4"
		lblIPv6     = "ipv6"
		lblCheckTCP = "check_tcp"
		lblV6PeerOK = "v6_peer_ok"
	)

	both := nc.enableIPv4 && nc.enableIPv6
	insns := make(asm.Instructions, 0, 64)

	// 1. Check skb->mark: immediately pass paqet-ir's own raw TX packets (SO_MARK == 0x50514554).
	insns = append(insns,
		asm.LoadMem(asm.R0, asm.R1, skbOffsetMark, asm.Word),
		asm.JEq.Imm32(asm.R0, int32(nc.socketMark), lblPass),
	)

	// 2. Load packet data and data_end pointers from __sk_buff; verify Ethernet header (14B).
	insns = append(insns,
		asm.LoadMem(asm.R2, asm.R1, skbOffsetData, asm.Word),
		asm.LoadMem(asm.R3, asm.R1, skbOffsetDataEnd, asm.Word),
		asm.Mov.Reg(asm.R4, asm.R2),
		asm.Add.Imm(asm.R4, ethHdrLen),
		asm.JGT.Reg(asm.R4, asm.R3, lblPass),
		asm.LoadMem(asm.R5, asm.R2, ethOffsetType, asm.Half),
	)

	// 3. Dispatch on EtherType (R4 = L3 header start, R3 = data_end).
	switch {
	case both:
		insns = append(insns,
			asm.JEq.Imm32(asm.R5, int32(net16ToNative(etherTypeIPv4)), lblIPv4),
			asm.JEq.Imm32(asm.R5, int32(net16ToNative(etherTypeIPv6)), lblIPv6),
			asm.Ja.Label(lblPass),
		)
	case nc.enableIPv4:
		insns = append(insns,
			asm.JNE.Imm32(asm.R5, int32(net16ToNative(etherTypeIPv4)), lblPass),
		)
	case nc.enableIPv6:
		insns = append(insns,
			asm.JNE.Imm32(asm.R5, int32(net16ToNative(etherTypeIPv6)), lblPass),
		)
	}

	// 4. IPv4 branch: verify 20B IPv4 header, proto==TCP, non-fragment, optional peer dst IP, variable IHL.
	if nc.enableIPv4 {
		v4Start := asm.Mov.Reg(asm.R5, asm.R4)
		if both {
			v4Start = v4Start.WithSymbol(lblIPv4)
		}
		insns = append(insns,
			v4Start,
			asm.Add.Imm(asm.R5, ipv4MinHdrLen),
			asm.JGT.Reg(asm.R5, asm.R3, lblPass),

			// ip->protocol == IPPROTO_TCP (6)
			asm.LoadMem(asm.R0, asm.R4, ipv4OffsetProto, asm.Byte),
			asm.JNE.Imm32(asm.R0, ipProtoTCP, lblPass),

			// Skip non-first IPv4 fragments (frag_off & 0x1fff != 0).
			asm.LoadMem(asm.R0, asm.R4, ipv4OffsetFrag, asm.Half),
			asm.And.Imm32(asm.R0, int32(net16ToNative(ipv4FragOffMask))),
			asm.JNE.Imm32(asm.R0, 0, lblPass),
		)

		if nc.peerIPv4.IsValid() {
			v4Bytes := nc.peerIPv4.As4()
			insns = append(insns,
				asm.LoadMem(asm.R0, asm.R4, ipv4OffsetDst, asm.Word),
				asm.JNE.Imm32(asm.R0, int32(net32ToNative(v4Bytes[:])), lblPass),
			)
		}

		// Variable IPv4 header length: ihl_bytes = (ver_ihl & 0x0f) << 2; require >= 20 so verifier
		// proves bounded positive scalar offset [20, 60] before R4 += R0.
		insns = append(insns,
			asm.LoadMem(asm.R0, asm.R4, 0, asm.Byte),
			asm.And.Imm(asm.R0, 0x0f),
			asm.LSh.Imm(asm.R0, 2),
			asm.JLT.Imm(asm.R0, ipv4MinHdrLen, lblPass),
			asm.Add.Reg(asm.R4, asm.R0),
		)

		if nc.enableIPv6 {
			insns = append(insns, asm.Ja.Label(lblCheckTCP))
		}
	}

	// 5. IPv6 branch: verify 40B IPv6 header, next_hdr==TCP, optional peer/prefix dst match, R4 += 40.
	if nc.enableIPv6 {
		v6Start := asm.Mov.Reg(asm.R5, asm.R4)
		if both {
			v6Start = v6Start.WithSymbol(lblIPv6)
		}
		insns = append(insns,
			v6Start,
			asm.Add.Imm(asm.R5, ipv6HdrLen),
			asm.JGT.Reg(asm.R5, asm.R3, lblPass),

			// ip6->nexthdr == IPPROTO_TCP (6)
			asm.LoadMem(asm.R0, asm.R4, ipv6OffsetNextHdr, asm.Byte),
			asm.JNE.Imm32(asm.R0, ipProtoTCP, lblPass),
		)

		if len(nc.peerIPv6) > 0 {
			for i, pfx := range nc.peerIPv6 {
				missLabel := lblPass
				if i+1 < len(nc.peerIPv6) {
					missLabel = fmt.Sprintf("v6_peer_%d", i+1)
				}
				peerInsns := buildIPv6PrefixMatch(pfx, missLabel)
				if i > 0 {
					peerInsns[0] = peerInsns[0].WithSymbol(fmt.Sprintf("v6_peer_%d", i))
				}
				insns = append(insns, peerInsns...)
				if i+1 < len(nc.peerIPv6) {
					insns = append(insns, asm.Ja.Label(lblV6PeerOK))
				}
			}
		}

		v6Advance := asm.Add.Imm(asm.R4, ipv6HdrLen)
		if len(nc.peerIPv6) > 1 {
			v6Advance = v6Advance.WithSymbol(lblV6PeerOK)
		}
		insns = append(insns, v6Advance)
	}

	// 6. Shared TCP check (R4 = L4 TCP header start, R3 = data_end):
	//    verify 20B TCP header, check RST flag (0x04), check src_port==port || dst_port==port.
	tcpStart := asm.Mov.Reg(asm.R5, asm.R4)
	if both {
		tcpStart = tcpStart.WithSymbol(lblCheckTCP)
	}
	portNative := int32(net16ToNative(nc.tunnelPort))
	insns = append(insns,
		tcpStart,
		asm.Add.Imm(asm.R5, tcpMinHdrLen),
		asm.JGT.Reg(asm.R5, asm.R3, lblPass),

		// (tcp->flags & 0x04) != 0
		asm.LoadMem(asm.R0, asm.R4, tcpOffsetFlags, asm.Byte),
		asm.And.Imm32(asm.R0, tcpFlagRST),
		asm.JEq.Imm32(asm.R0, 0, lblPass),

		// src_port == tunnelPort || dst_port == tunnelPort
		asm.LoadMem(asm.R0, asm.R4, tcpOffsetSrcPort, asm.Half),
		asm.JEq.Imm32(asm.R0, portNative, lblDrop),
		asm.LoadMem(asm.R0, asm.R4, tcpOffsetDstPort, asm.Half),
		asm.JEq.Imm32(asm.R0, portNative, lblDrop),
	)

	// 7. Return verdicts: TC_ACT_OK (0) / TC_ACT_SHOT (2).
	insns = append(insns,
		asm.Mov.Imm(asm.R0, int32(TCActOK)).WithSymbol(lblPass),
		asm.Return(),
		asm.Mov.Imm(asm.R0, int32(TCActShot)).WithSymbol(lblDrop),
		asm.Return(),
	)

	return insns, nil
}

// BuildRSTGuardSpec builds an ebpf.ProgramSpec ready for ebpf.NewProgram and link.AttachTCX.
func BuildRSTGuardSpec(cfg GuardConfig) (*ciliumebpf.ProgramSpec, error) {
	insns, err := BuildRSTGuardProgram(cfg)
	if err != nil {
		return nil, err
	}
	return &ciliumebpf.ProgramSpec{
		Name:         "paqet_rst_guard",
		Type:         ciliumebpf.SchedCLS,
		AttachType:   ciliumebpf.AttachNone,
		Instructions: insns,
		License:      "Dual MIT/GPL",
	}, nil
}

func buildIPv6PrefixMatch(pfx netip.Prefix, missLabel string) asm.Instructions {
	masked := pfx.Masked()
	addrBytes := masked.Addr().As16()
	maskBytes := ipv6PrefixMask(masked.Bits())

	var out asm.Instructions
	for w := 0; w < 4; w++ {
		mChunk := maskBytes[w*4 : w*4+4]
		mVal := binary.BigEndian.Uint32(mChunk)
		if mVal == 0 {
			continue
		}
		off := ipv6OffsetDst + int16(w*4)
		out = append(out, asm.LoadMem(asm.R0, asm.R4, off, asm.Word))
		if mVal != 0xffffffff {
			out = append(out, asm.And.Imm32(asm.R0, int32(net32ToNative(mChunk))))
		}
		aChunk := addrBytes[w*4 : w*4+4]
		out = append(out, asm.JNE.Imm32(asm.R0, int32(net32ToNative(aChunk)), missLabel))
	}
	return out
}

func ipv6PrefixMask(bits int) [16]byte {
	var mask [16]byte
	for i := 0; i < 16 && bits > 0; i++ {
		if bits >= 8 {
			mask[i] = 0xff
			bits -= 8
		} else {
			mask[i] = byte(0xff << (8 - bits))
			bits = 0
		}
	}
	return mask
}

func net16ToNative(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func net32ToNative(b []byte) uint32 {
	return binary.NativeEndian.Uint32(b[:4])
}
