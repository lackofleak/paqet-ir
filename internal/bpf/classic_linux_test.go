//go:build linux

package bpf

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// evalClassicBPF executes a Linux classic BPF program against raw Ethernet packet bytes
// and a simulated kernel sk_buff pkt_type (e.g. PACKET_HOST=0, PACKET_OUTGOING=4).
func evalClassicBPF(t *testing.T, prog []unix.SockFilter, pkt []byte, pktType uint32) uint32 {
	t.Helper()
	var A, X uint32
	pc := 0
	for steps := 0; steps < 10000; steps++ {
		if pc < 0 || pc >= len(prog) {
			t.Fatalf("BPF PC out of bounds: pc=%d len=%d", pc, len(prog))
		}
		ins := prog[pc]
		pc++
		switch ins.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			if ins.K == skfAdOff+skfAdPkttype {
				A = pktType
			} else {
				if int(ins.K)+4 > len(pkt) {
					return 0
				}
				A = binary.BigEndian.Uint32(pkt[ins.K : ins.K+4])
			}
		case unix.BPF_LD | unix.BPF_H | unix.BPF_ABS:
			if int(ins.K)+2 > len(pkt) {
				return 0
			}
			A = uint32(binary.BigEndian.Uint16(pkt[ins.K : ins.K+2]))
		case unix.BPF_LD | unix.BPF_B | unix.BPF_ABS:
			if int(ins.K)+1 > len(pkt) {
				return 0
			}
			A = uint32(pkt[ins.K])
		case unix.BPF_LD | unix.BPF_H | unix.BPF_IND:
			off := int(X) + int(ins.K)
			if off+2 > len(pkt) {
				return 0
			}
			A = uint32(binary.BigEndian.Uint16(pkt[off : off+2]))
		case unix.BPF_LD | unix.BPF_B | unix.BPF_IND:
			off := int(X) + int(ins.K)
			if off+1 > len(pkt) {
				return 0
			}
			A = uint32(pkt[off])
		case unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH:
			if int(ins.K)+1 > len(pkt) {
				return 0
			}
			X = uint32(pkt[ins.K]&0x0f) * 4
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			A &= ins.K
		case unix.BPF_JMP | unix.BPF_JA:
			pc += int(ins.K)
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if A == ins.K {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			if A&ins.K != 0 {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return ins.K
		default:
			t.Fatalf("unsupported BPF opcode 0x%x at pc=%d", ins.Code, pc-1)
		}
	}
	t.Fatal("BPF program did not terminate")
	return 0
}

func makeTestIPv4TCPFrame(srcIP, dstIP string, srcPort, dstPort uint16, proto uint8, flags uint8, fragOff uint16, ihlWords uint8) []byte {
	ihl := int(ihlWords) * 4
	frame := make([]byte, 14+ihl+20)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	frame[14] = (4 << 4) | (ihlWords & 0x0f)
	binary.BigEndian.PutUint16(frame[16:18], uint16(ihl+20))
	binary.BigEndian.PutUint16(frame[20:22], fragOff)
	frame[22] = 64
	frame[23] = proto
	s4 := netip.MustParseAddr(srcIP).As4()
	d4 := netip.MustParseAddr(dstIP).As4()
	copy(frame[26:30], s4[:])
	copy(frame[30:34], d4[:])

	tcp := frame[14+ihl:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4
	tcp[13] = flags
	return frame
}

func makeTestIPv6TCPFrame(srcIP, dstIP string, srcPort, dstPort uint16, nextHdr uint8, flags uint8) []byte {
	frame := make([]byte, 14+40+20)
	binary.BigEndian.PutUint16(frame[12:14], 0x86DD)
	frame[14] = 6 << 4
	binary.BigEndian.PutUint16(frame[18:20], 20)
	frame[20] = nextHdr
	frame[21] = 64
	s16 := netip.MustParseAddr(srcIP).As16()
	d16 := netip.MustParseAddr(dstIP).As16()
	copy(frame[22:38], s16[:])
	copy(frame[38:54], d16[:])

	tcp := frame[54:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 5 << 4
	tcp[13] = flags
	return frame
}

func TestCompileRxFilter_VMValidation(t *testing.T) {
	// Dual-stack Kharej with IPv6 rotation CIDR distinct from peer_ipv6.
	opts := FilterOptions{
		Role:             RoleKharej,
		TunnelPort:       2053,
		PeerIPv4:         "198.51.100.10",
		PeerIPv6:         "2001:db8:999::10",
		IPv6RotationCIDR: "2001:db8:100:200::/76", // Tests non-32-bit-aligned prefix masking!
	}
	prog, err := CompileRxFilter(opts)
	if err != nil {
		t.Fatalf("CompileRxFilter: %v", err)
	}

	cases := []struct {
		name    string
		frame   []byte
		pktType uint32
		wantHit bool
	}{
		{
			name:    "ipv4_inbound_match",
			frame:   makeTestIPv4TCPFrame("198.51.100.10", "203.0.113.1", 51234, 2053, 6, 0x18, 0, 5),
			pktType: unix.PACKET_HOST,
			wantHit: true,
		},
		{
			name:    "ipv4_inbound_with_ip_options_ihl6_match",
			frame:   makeTestIPv4TCPFrame("198.51.100.10", "203.0.113.1", 51234, 2053, 6, 0x10, 0, 6),
			pktType: unix.PACKET_HOST,
			wantHit: true,
		},
		{
			name:    "ipv4_outbound_rejected",
			frame:   makeTestIPv4TCPFrame("198.51.100.10", "203.0.113.1", 51234, 2053, 6, 0x18, 0, 5),
			pktType: unix.PACKET_OUTGOING,
			wantHit: false,
		},
		{
			name:    "ipv4_wrong_src_ip_rejected",
			frame:   makeTestIPv4TCPFrame("198.51.100.11", "203.0.113.1", 51234, 2053, 6, 0x18, 0, 5),
			pktType: unix.PACKET_HOST,
			wantHit: false,
		},
		{
			name:    "ipv4_wrong_dst_port_rejected",
			frame:   makeTestIPv4TCPFrame("198.51.100.10", "203.0.113.1", 2053, 443, 6, 0x18, 0, 5),
			pktType: unix.PACKET_HOST,
			wantHit: false,
		},
		{
			name:    "ipv4_udp_rejected",
			frame:   makeTestIPv4TCPFrame("198.51.100.10", "203.0.113.1", 51234, 2053, 17, 0, 0, 5),
			pktType: unix.PACKET_HOST,
			wantHit: false,
		},
		{
			name:    "ipv4_non_first_fragment_rejected",
			frame:   makeTestIPv4TCPFrame("198.51.100.10", "203.0.113.1", 51234, 2053, 6, 0x18, 0x0010, 5),
			pktType: unix.PACKET_HOST,
			wantHit: false,
		},
		{
			name:    "ipv6_exact_peer_match",
			frame:   makeTestIPv6TCPFrame("2001:db8:999::10", "2001:db8:200::1", 52000, 2053, 6, 0x02),
			pktType: unix.PACKET_HOST,
			wantHit: true,
		},
		{
			name:    "ipv6_rotation_cidr_76_match",
			frame:   makeTestIPv6TCPFrame("2001:db8:100:200:000f:abcd::1234", "2001:db8:200::1", 52000, 2053, 6, 0x18),
			pktType: unix.PACKET_HOST,
			wantHit: true,
		},
		{
			name:    "ipv6_rotation_cidr_76_outside_rejected",
			frame:   makeTestIPv6TCPFrame("2001:db8:100:200:0010::1234", "2001:db8:200::1", 52000, 2053, 6, 0x18),
			pktType: unix.PACKET_HOST,
			wantHit: false,
		},
		{
			name:    "ipv6_wrong_port_rejected",
			frame:   makeTestIPv6TCPFrame("2001:db8:999::10", "2001:db8:200::1", 2053, 8443, 6, 0x18),
			pktType: unix.PACKET_HOST,
			wantHit: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalClassicBPF(t, prog, tc.frame, tc.pktType) != 0
			if got != tc.wantHit {
				t.Fatalf("got match=%v, want %v", got, tc.wantHit)
			}
		})
	}
}

func TestCompileCanaryFilter_VMValidation(t *testing.T) {
	opts := FilterOptions{
		Role:       RoleIran,
		TunnelPort: 443,
		PeerIPv4:   "203.0.113.20",
		PeerIPv6:   "2001:db8:200::20",
	}
	prog, err := CompileCanaryFilter(opts)
	if err != nil {
		t.Fatalf("CompileCanaryFilter: %v", err)
	}

	cases := []struct {
		name    string
		frame   []byte
		pktType uint32
		wantHit bool
	}{
		{
			name:    "outbound_ipv4_rst_matched",
			frame:   makeTestIPv4TCPFrame("198.51.100.5", "203.0.113.20", 49152, 443, 6, 0x04, 0, 5),
			pktType: unix.PACKET_OUTGOING,
			wantHit: true,
		},
		{
			name:    "outbound_ipv4_rst_ack_matched",
			frame:   makeTestIPv4TCPFrame("198.51.100.5", "203.0.113.20", 49152, 443, 6, 0x14, 0, 5),
			pktType: unix.PACKET_OUTGOING,
			wantHit: true,
		},
		{
			name:    "inbound_ipv4_rst_ignored",
			frame:   makeTestIPv4TCPFrame("198.51.100.5", "203.0.113.20", 49152, 443, 6, 0x04, 0, 5),
			pktType: unix.PACKET_HOST,
			wantHit: false,
		},
		{
			name:    "outbound_ipv4_fin_ack_ignored",
			frame:   makeTestIPv4TCPFrame("198.51.100.5", "203.0.113.20", 49152, 443, 6, 0x11, 0, 5),
			pktType: unix.PACKET_OUTGOING,
			wantHit: false,
		},
		{
			name:    "outbound_ipv6_rst_matched",
			frame:   makeTestIPv6TCPFrame("2001:db8:100::5", "2001:db8:200::20", 49152, 443, 6, 0x04),
			pktType: unix.PACKET_OUTGOING,
			wantHit: true,
		},
		{
			name:    "outbound_ipv6_psh_ack_ignored",
			frame:   makeTestIPv6TCPFrame("2001:db8:100::5", "2001:db8:200::20", 49152, 443, 6, 0x18),
			pktType: unix.PACKET_OUTGOING,
			wantHit: false,
		},
		{
			name:    "outbound_ipv6_wrong_dst_port_ignored",
			frame:   makeTestIPv6TCPFrame("2001:db8:100::5", "2001:db8:200::20", 443, 8443, 6, 0x04),
			pktType: unix.PACKET_OUTGOING,
			wantHit: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalClassicBPF(t, prog, tc.frame, tc.pktType) != 0
			if got != tc.wantHit {
				t.Fatalf("got match=%v, want %v", got, tc.wantHit)
			}
		})
	}
}

func TestCompileRejectAllFilter(t *testing.T) {
	prog := CompileRejectAllFilter()
	frame := makeTestIPv4TCPFrame("198.51.100.10", "203.0.113.1", 51234, 2053, 6, 0x18, 0, 5)
	if got := evalClassicBPF(t, prog, frame, unix.PACKET_HOST); got != 0 {
		t.Fatalf("expected reject-all filter to return 0, got %d", got)
	}
}
