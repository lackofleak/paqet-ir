package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// minimalBPFVM executes raw marshaled Linux eBPF bytecode (8-byte struct bpf_insn)
// against a simulated __sk_buff context and packet byte slice, enforcing strict
// packet bounds checks mirroring the Linux kernel BPF verifier.
type minimalBPFVM struct {
	insns []rawBPFInsn
}

type rawBPFInsn struct {
	op   uint8
	regs uint8
	off  int16
	imm  int32
}

func (in rawBPFInsn) dst() uint8 { return in.regs & 0x0f }
func (in rawBPFInsn) src() uint8 { return (in.regs >> 4) & 0x0f }

// Virtual base addresses in our minimal eBPF VM address space.
const (
	vmCtxBase uint64 = 0x1000_0000
	vmPktBase uint64 = 0x2000_0000
)

func nativeByteOrder() binary.ByteOrder {
	if binary.NativeEndian.Uint16([]byte{0x01, 0x02}) == 0x0102 {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

func compileVM(t *testing.T, cfg GuardConfig) (*minimalBPFVM, int) {
	t.Helper()
	insns, err := BuildRSTGuardProgram(cfg)
	if err != nil {
		t.Fatalf("BuildRSTGuardProgram(%+v): %v", cfg, err)
	}
	bo := nativeByteOrder()
	var buf bytes.Buffer
	if err := insns.Marshal(&buf, bo); err != nil {
		t.Fatalf("asm.Instructions.Marshal failed (dangling label or invalid encoding): %v", err)
	}
	raw := buf.Bytes()
	if len(raw) == 0 || len(raw)%8 != 0 {
		t.Fatalf("unexpected marshaled bytecode length %d", len(raw))
	}

	n := len(raw) / 8
	decoded := make([]rawBPFInsn, n)
	for i := 0; i < n; i++ {
		off := i * 8
		decoded[i] = rawBPFInsn{
			op:   raw[off],
			regs: raw[off+1],
			off:  int16(bo.Uint16(raw[off+2 : off+4])),
			imm:  int32(bo.Uint32(raw[off+4 : off+8])),
		}
	}

	// Verify static control-flow properties: every jump target is in-bounds and forward (DAG).
	for pc, in := range decoded {
		cls := in.op & 0x07
		if cls == 0x05 || cls == 0x06 { // BPF_JMP or BPF_JMP32
			op := in.op & 0xf0
			if op == 0x90 { // BPF_EXIT
				continue
			}
			target := pc + 1 + int(in.off)
			if target <= pc || target >= n {
				t.Fatalf("pc=%d invalid jump target=%d (off=%d, total=%d)", pc, target, in.off, n)
			}
		}
	}

	return &minimalBPFVM{insns: decoded}, n
}

func (vm *minimalBPFVM) run(t *testing.T, pkt []byte, skbMark uint32) uint32 {
	t.Helper()

	var regs [11]uint64
	regs[1] = vmCtxBase // R1 = PTR_TO_CTX

	pktEnd := vmPktBase + uint64(len(pkt))

	readMem := func(addr uint64, size int) uint64 {
		// Context reads (__sk_buff)
		if addr >= vmCtxBase && addr < vmCtxBase+256 {
			ctxOff := int16(addr - vmCtxBase)
			if size != 4 {
				t.Fatalf("invalid __sk_buff load size %d at off=%d", size, ctxOff)
			}
			switch ctxOff {
			case skbOffsetMark:
				return uint64(skbMark)
			case skbOffsetData:
				return vmPktBase
			case skbOffsetDataEnd:
				return pktEnd
			default:
				t.Fatalf("unexpected __sk_buff load at off=%d", ctxOff)
			}
		}
		// Direct packet reads (strict bounds check)
		if addr >= vmPktBase && addr+uint64(size) <= pktEnd {
			pOff := int(addr - vmPktBase)
			switch size {
			case 1:
				return uint64(pkt[pOff])
			case 2:
				return uint64(binary.NativeEndian.Uint16(pkt[pOff : pOff+2]))
			case 4:
				return uint64(binary.NativeEndian.Uint32(pkt[pOff : pOff+4]))
			case 8:
				return binary.NativeEndian.Uint64(pkt[pOff : pOff+8])
			default:
				t.Fatalf("unsupported packet load size %d", size)
			}
		}
		t.Fatalf("OUT-OF-BOUNDS memory read: addr=0x%x size=%d (pkt=[0x%x, 0x%x))", addr, size, vmPktBase, pktEnd)
		return 0
	}

	const maxSteps = 512
	for pc, steps := 0, 0; pc < len(vm.insns); steps++ {
		if steps > maxSteps {
			t.Fatalf("eBPF VM exceeded %d steps (infinite loop?)", maxSteps)
		}
		in := vm.insns[pc]
		cls := in.op & 0x07
		srcBit := (in.op >> 3) & 0x01 // 0 = BPF_K (imm), 1 = BPF_X (reg)
		code := in.op & 0xf0
		dst := in.dst()
		src := in.src()

		switch cls {
		case 0x01: // BPF_LDX (LoadMem)
			mode := in.op & 0xe0
			if mode != 0x60 { // BPF_MEM
				t.Fatalf("pc=%d unsupported LDX mode 0x%x", pc, in.op)
			}
			sizeBits := in.op & 0x18
			var sz int
			switch sizeBits {
			case 0x10: // BPF_B
				sz = 1
			case 0x08: // BPF_H
				sz = 2
			case 0x00: // BPF_W
				sz = 4
			case 0x18: // BPF_DW
				sz = 8
			}
			addr := uint64(int64(regs[src]) + int64(in.off))
			regs[dst] = readMem(addr, sz)
			pc++

		case 0x04: // BPF_ALU (32-bit, zero-extends result into 64-bit register)
			var rhs uint32
			if srcBit == 1 {
				rhs = uint32(regs[src])
			} else {
				rhs = uint32(in.imm)
			}
			lhs := uint32(regs[dst])
			switch code {
			case 0x00: // ADD
				regs[dst] = uint64(lhs + rhs)
			case 0x50: // AND
				regs[dst] = uint64(lhs & rhs)
			case 0x60: // LSH
				regs[dst] = uint64(lhs << (rhs & 31))
			case 0x70: // RSH
				regs[dst] = uint64(lhs >> (rhs & 31))
			case 0xb0: // MOV
				regs[dst] = uint64(rhs)
			default:
				t.Fatalf("pc=%d unsupported ALU32 op 0x%x", pc, in.op)
			}
			pc++

		case 0x07: // BPF_ALU64
			var rhs uint64
			if srcBit == 1 {
				rhs = regs[src]
			} else {
				rhs = uint64(int64(in.imm)) // 64-bit sign-extended immediate per BPF ISA!
			}
			lhs := regs[dst]
			switch code {
			case 0x00: // ADD
				regs[dst] = lhs + rhs
			case 0x50: // AND
				regs[dst] = lhs & rhs
			case 0x60: // LSH
				regs[dst] = lhs << (rhs & 63)
			case 0x70: // RSH
				regs[dst] = lhs >> (rhs & 63)
			case 0xb0: // MOV
				regs[dst] = rhs
			default:
				t.Fatalf("pc=%d unsupported ALU64 op 0x%x", pc, in.op)
			}
			pc++

		case 0x05: // BPF_JMP (64-bit)
			if code == 0x90 { // BPF_EXIT
				return uint32(regs[0])
			}
			if code == 0x00 { // BPF_JA
				pc = pc + 1 + int(in.off)
				continue
			}
			var rhs uint64
			if srcBit == 1 {
				rhs = regs[src]
			} else {
				rhs = uint64(int64(in.imm)) // sign-extended per BPF ISA!
			}
			lhs := regs[dst]
			taken := evalCond64(t, pc, code, lhs, rhs)
			if taken {
				pc = pc + 1 + int(in.off)
			} else {
				pc++
			}

		case 0x06: // BPF_JMP32 (32-bit)
			var rhs uint32
			if srcBit == 1 {
				rhs = uint32(regs[src])
			} else {
				rhs = uint32(in.imm)
			}
			lhs := uint32(regs[dst])
			taken := evalCond32(t, pc, code, lhs, rhs)
			if taken {
				pc = pc + 1 + int(in.off)
			} else {
				pc++
			}

		default:
			t.Fatalf("pc=%d unsupported BPF instruction class 0x%x (op=0x%02x)", pc, cls, in.op)
		}
	}
	t.Fatal("eBPF program fell off end without BPF_EXIT")
	return 0
}

func evalCond64(t *testing.T, pc int, code uint8, lhs, rhs uint64) bool {
	t.Helper()
	switch code {
	case 0x10: // JEQ
		return lhs == rhs
	case 0x20: // JGT (unsigned)
		return lhs > rhs
	case 0x30: // JGE (unsigned)
		return lhs >= rhs
	case 0x50: // JNE
		return lhs != rhs
	case 0xa0: // JLT (unsigned)
		return lhs < rhs
	case 0xb0: // JLE (unsigned)
		return lhs <= rhs
	default:
		t.Fatalf("pc=%d unsupported JMP64 code 0x%x", pc, code)
		return false
	}
}

func evalCond32(t *testing.T, pc int, code uint8, lhs, rhs uint32) bool {
	t.Helper()
	switch code {
	case 0x10: // JEQ
		return lhs == rhs
	case 0x20: // JGT (unsigned)
		return lhs > rhs
	case 0x30: // JGE (unsigned)
		return lhs >= rhs
	case 0x50: // JNE
		return lhs != rhs
	case 0xa0: // JLT (unsigned)
		return lhs < rhs
	case 0xb0: // JLE (unsigned)
		return lhs <= rhs
	default:
		t.Fatalf("pc=%d unsupported JMP32 code 0x%x", pc, code)
		return false
	}
}

// Packet builders for deterministic testing.
func buildIPv4TCPFrame(srcIP, dstIP string, srcPort, dstPort uint16, flags byte, ihlWords int, fragOff uint16, proto byte) []byte {
	if ihlWords < 5 {
		ihlWords = 5
	}
	ipLen := ihlWords * 4
	frame := make([]byte, 14+ipLen+20)
	// Ethernet
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	// IPv4
	ip := frame[14 : 14+ipLen]
	ip[0] = byte(0x40 | (ihlWords & 0x0f))
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen+20))
	binary.BigEndian.PutUint16(ip[6:8], fragOff)
	ip[8] = 64
	ip[9] = proto
	s := netip.MustParseAddr(srcIP).As4()
	d := netip.MustParseAddr(dstIP).As4()
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	// TCP
	tcp := frame[14+ipLen:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 0x50
	tcp[13] = flags
	return frame
}

func buildIPv6TCPFrame(srcIP, dstIP string, srcPort, dstPort uint16, flags byte, nextHdr byte) []byte {
	frame := make([]byte, 14+40+20)
	// Ethernet
	binary.BigEndian.PutUint16(frame[12:14], 0x86DD)
	// IPv6
	ip6 := frame[14 : 14+40]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], 20)
	ip6[6] = nextHdr
	ip6[7] = 64
	s := netip.MustParseAddr(srcIP).As16()
	d := netip.MustParseAddr(dstIP).As16()
	copy(ip6[8:24], s[:])
	copy(ip6[24:40], d[:])
	// TCP
	tcp := frame[14+40:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 0x50
	tcp[13] = flags
	return frame
}

func buildARPFrame() []byte {
	frame := make([]byte, 42)
	binary.BigEndian.PutUint16(frame[12:14], 0x0806)
	return frame
}

func TestBuildRSTGuardProgram_AssembleAllModes(t *testing.T) {
	configs := []struct {
		name string
		cfg  GuardConfig
	}{
		{
			name: "ipv4_only_unscoped",
			cfg: GuardConfig{
				TunnelPort: 9443,
				EnableIPv4: true,
			},
		},
		{
			name: "ipv4_only_with_peer",
			cfg: GuardConfig{
				TunnelPort: 9443,
				EnableIPv4: true,
				PeerIPv4:   netip.MustParseAddr("198.51.100.200"),
			},
		},
		{
			name: "ipv6_only_unscoped",
			cfg: GuardConfig{
				TunnelPort: 9443,
				EnableIPv6: true,
			},
		},
		{
			name: "ipv6_only_single_and_cidr",
			cfg: GuardConfig{
				TunnelPort: 9443,
				EnableIPv6: true,
				PeerIPv6: []netip.Prefix{
					netip.MustParsePrefix("2001:db8:2::10/128"),
					netip.MustParsePrefix("2001:db8:1::/64"),
				},
			},
		},
		{
			name: "dual_stack_unscoped",
			cfg: GuardConfig{
				TunnelPort: 9443,
				EnableIPv4: true,
				EnableIPv6: true,
			},
		},
		{
			name: "dual_stack_full_peers",
			cfg: GuardConfig{
				TunnelPort: 9443,
				EnableIPv4: true,
				EnableIPv6: true,
				PeerIPv4:   netip.MustParseAddr("198.51.100.200"),
				PeerIPv6: []netip.Prefix{
					netip.MustParsePrefix("2001:db8:1::/64"),
				},
			},
		},
		{
			name: "default_flags_infers_dual_stack",
			cfg: GuardConfig{
				TunnelPort: 443,
			},
		},
	}

	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			_, insnCount := compileVM(t, tc.cfg)
			spec, err := BuildRSTGuardSpec(tc.cfg)
			if err != nil {
				t.Fatalf("BuildRSTGuardSpec: %v", err)
			}
			if spec.Type != ciliumebpf.SchedCLS {
				t.Fatalf("spec.Type = %v, want SchedCLS", spec.Type)
			}
			if spec.AttachType != ciliumebpf.AttachNone {
				t.Fatalf("spec.AttachType = %v, want AttachNone", spec.AttachType)
			}
			if len(spec.Name) > 15 {
				t.Fatalf("spec.Name %q exceeds 15-byte BPF_OBJ_NAME_LEN-1", spec.Name)
			}
			if insnCount < 15 || insnCount > 128 {
				t.Fatalf("unexpected instruction count %d (expected compact program in [15, 128])", insnCount)
			}
			t.Logf("%s: %d eBPF instructions assembled cleanly", tc.name, insnCount)
		})
	}
}

func TestBuildRSTGuardProgram_ValidationErrors(t *testing.T) {
	bad := []GuardConfig{
		{TunnelPort: 0, EnableIPv4: true},
		{TunnelPort: 9443, EnableIPv4: true, PeerIPv4: netip.MustParseAddr("2001:db8::1")},
		{TunnelPort: 9443, EnableIPv4: true, PeerIPv4: netip.MustParseAddr("0.0.0.0")},
		{TunnelPort: 9443, EnableIPv6: true, PeerIPv6: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}},
		{TunnelPort: 9443, EnableIPv6: true, PeerIPv6: []netip.Prefix{netip.MustParsePrefix("::/0")}},
	}
	for i, cfg := range bad {
		if _, err := BuildRSTGuardProgram(cfg); err == nil {
			t.Errorf("case %d (%+v): expected validation error, got nil", i, cfg)
		}
	}
}

func TestRSTGuard_BytecodeDecisionMatrix_DualStack(t *testing.T) {
	const tunnelPort uint16 = 9443
	// Intentionally use 198.51.100.200 (last octet 0xc8 has bit 31 set in LE u32)
	// to verify JMP32 handles high-bit IPv4 addresses without sign-extension bugs!
	cfg := GuardConfig{
		TunnelPort: tunnelPort,
		SocketMark: DefaultTunnelSocketMark,
		EnableIPv4: true,
		EnableIPv6: true,
		PeerIPv4:   netip.MustParseAddr("198.51.100.200"),
		PeerIPv6: []netip.Prefix{
			netip.MustParsePrefix("2001:db8:1::/64"),
			netip.MustParsePrefix("2001:db8:9::42/128"),
		},
	}

	vm, insnCount := compileVM(t, cfg)
	t.Logf("Dual-Stack + IPv4 peer + IPv6 /64 & /128 peer guard: %d instructions", insnCount)

	const (
		flagRST    = 0x04
		flagRSTACK = 0x14
		flagPA     = 0x18
		flagSYN    = 0x02
		flagACK    = 0x10
		flagDF     = 0x4000
	)

	cases := []struct {
		name string
		pkt  []byte
		mark uint32
		want uint32
	}{
		// 1. Kernel IPv4 TCP RST / RST+ACK on tunnel port -> TC_ACT_SHOT
		{
			name: "ipv4_kernel_rst_dport_tunnel",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagRST, 5, flagDF, 6),
			mark: 0,
			want: TCActShot,
		},
		{
			name: "ipv4_kernel_rstack_sport_tunnel",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", tunnelPort, 51234, flagRSTACK, 5, flagDF, 6),
			mark: 0,
			want: TCActShot,
		},
		{
			name: "ipv4_kernel_rst_with_ip_options_ihl7",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 42000, tunnelPort, flagRST, 7, 0, 6),
			mark: 0,
			want: TCActShot,
		},

		// 2. Kernel IPv6 TCP RST / RST+ACK on tunnel port -> TC_ACT_SHOT
		{
			name: "ipv6_kernel_rst_cidr_dport_tunnel",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", 51234, tunnelPort, flagRST, 6),
			mark: 0,
			want: TCActShot,
		},
		{
			name: "ipv6_kernel_rstack_exact_peer_sport_tunnel",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:9::42", tunnelPort, 51234, flagRSTACK, 6),
			mark: 0,
			want: TCActShot,
		},

		// 3. paqet-ir own raw RST/decoy (SO_MARK == 0x50514554) -> TC_ACT_OK
		{
			name: "ipv4_marked_own_raw_rst_decoy_passes",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagRST, 5, flagDF, 6),
			mark: DefaultTunnelSocketMark,
			want: TCActOK,
		},
		{
			name: "ipv6_marked_own_raw_rst_decoy_passes",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", 51234, tunnelPort, flagRST, 6),
			mark: DefaultTunnelSocketMark,
			want: TCActOK,
		},

		// 4. Normal non-RST TCP (PA / SYN / ACK) on tunnel port -> TC_ACT_OK
		{
			name: "ipv4_normal_pa_tunnel_port_passes",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagPA, 5, flagDF, 6),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv4_normal_syn_tunnel_port_passes",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagSYN, 5, flagDF, 6),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv6_normal_pa_tunnel_port_passes",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", 51234, tunnelPort, flagPA, 6),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv6_normal_ack_tunnel_port_passes",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", tunnelPort, 51234, flagACK, 6),
			mark: 0,
			want: TCActOK,
		},

		// 5. SSH / Docker TCP RST on non-tunnel ports -> TC_ACT_OK
		{
			name: "ipv4_ssh_rst_port_22_passes",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 22, 55000, flagRST, 5, flagDF, 6),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv4_docker_rst_port_8080_passes",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 8080, 55000, flagRST, 5, flagDF, 6),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv6_ssh_rst_port_22_passes",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", 22, 55000, flagRST, 6),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv6_docker_rst_port_8080_passes",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", 8080, 55000, flagRST, 6),
			mark: 0,
			want: TCActOK,
		},

		// 6. Unrelated peer IP on tunnel port -> TC_ACT_OK
		{
			name: "ipv4_other_peer_rst_passes",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.201", 51234, tunnelPort, flagRST, 5, flagDF, 6),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv6_other_prefix_rst_passes",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:2::beef", 51234, tunnelPort, flagRST, 6),
			mark: 0,
			want: TCActOK,
		},

		// 7. Non-TCP protocols (UDP, ICMP, ARP) -> TC_ACT_OK
		{
			name: "ipv4_udp_tunnel_port_passes",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagRST, 5, flagDF, 17),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv6_icmpv6_passes",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", 51234, tunnelPort, flagRST, 58),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "arp_frame_passes",
			pkt:  buildARPFrame(),
			mark: 0,
			want: TCActOK,
		},

		// 8. Non-first IPv4 fragment & truncated / malformed frames -> TC_ACT_OK (zero OOB reads!)
		{
			name: "ipv4_non_first_fragment_passes",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagRST, 5, 0x0008, 6),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "ipv4_bad_ihl_lt_5_passes",
			pkt: func() []byte {
				f := buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagRST, 5, 0, 6)
				f[14] = 0x43 // ihl = 3 (12 bytes < 20)
				return f
			}(),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "truncated_eth_10B",
			pkt:  make([]byte, 10),
			mark: 0,
			want: TCActOK,
		},
		{
			name: "truncated_ipv4_hdr_30B",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagRST, 5, 0, 6)[:30],
			mark: 0,
			want: TCActOK,
		},
		{
			name: "truncated_ipv4_tcp_hdr_50B",
			pkt:  buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, flagRST, 5, 0, 6)[:50],
			mark: 0,
			want: TCActOK,
		},
		{
			name: "truncated_ipv6_tcp_hdr_70B",
			pkt:  buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", 51234, tunnelPort, flagRST, 6)[:70],
			mark: 0,
			want: TCActOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := vm.run(t, tc.pkt, tc.mark)
			if got != tc.want {
				t.Fatalf("VM verdict = %d, want %d (TC_ACT_OK=%d, TC_ACT_SHOT=%d)", got, tc.want, TCActOK, TCActShot)
			}
		})
	}
}

func TestRSTGuard_SingleStackIsolation(t *testing.T) {
	const tunnelPort uint16 = 8443
	v4RST := buildIPv4TCPFrame("203.0.113.5", "198.51.100.10", 50000, tunnelPort, 0x04, 5, 0x4000, 6)
	v6RST := buildIPv6TCPFrame("2001:db8::1", "2001:db8:1::10", 50000, tunnelPort, 0x04, 6)

	t.Run("ipv4_only_ignores_ipv6", func(t *testing.T) {
		vm, _ := compileVM(t, GuardConfig{TunnelPort: tunnelPort, EnableIPv4: true})
		if got := vm.run(t, v4RST, 0); got != TCActShot {
			t.Fatalf("v4 RST = %d, want TC_ACT_SHOT", got)
		}
		if got := vm.run(t, v6RST, 0); got != TCActOK {
			t.Fatalf("v6 RST in IPv4-only guard = %d, want TC_ACT_OK", got)
		}
	})

	t.Run("ipv6_only_ignores_ipv4", func(t *testing.T) {
		vm, _ := compileVM(t, GuardConfig{TunnelPort: tunnelPort, EnableIPv6: true})
		if got := vm.run(t, v6RST, 0); got != TCActShot {
			t.Fatalf("v6 RST = %d, want TC_ACT_SHOT", got)
		}
		if got := vm.run(t, v4RST, 0); got != TCActOK {
			t.Fatalf("v4 RST in IPv6-only guard = %d, want TC_ACT_OK", got)
		}
	})

	t.Run("ipv6_non_32bit_aligned_prefix_len_72", func(t *testing.T) {
		vm, _ := compileVM(t, GuardConfig{
			TunnelPort: tunnelPort,
			EnableIPv6: true,
			PeerIPv6:   []netip.Prefix{netip.MustParsePrefix("2001:db8:1:2:aa00::/72")},
		})
		matchPkt := buildIPv6TCPFrame("2001:db8::1", "2001:db8:1:2:aaff:1234::1", 50000, tunnelPort, 0x04, 6)
		missPkt := buildIPv6TCPFrame("2001:db8::1", "2001:db8:1:2:ab00::1", 50000, tunnelPort, 0x04, 6)
		if got := vm.run(t, matchPkt, 0); got != TCActShot {
			t.Fatalf("/72 matching IPv6 RST = %d, want TC_ACT_SHOT", got)
		}
		if got := vm.run(t, missPkt, 0); got != TCActOK {
			t.Fatalf("/72 non-matching IPv6 RST = %d, want TC_ACT_OK", got)
		}
	})
}

func TestRSTGuard_KernelVerifierAndProgRun(t *testing.T) {
	const tunnelPort uint16 = 9443
	spec, err := BuildRSTGuardSpec(GuardConfig{
		TunnelPort: tunnelPort,
		SocketMark: DefaultTunnelSocketMark,
		EnableIPv4: true,
		EnableIPv6: true,
		PeerIPv4:   netip.MustParseAddr("198.51.100.200"),
		PeerIPv6:   []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")},
	})
	if err != nil {
		t.Fatalf("BuildRSTGuardSpec: %v", err)
	}

	prog, err := ciliumebpf.NewProgram(spec)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("skipping live kernel BPF verifier / prog.Run test (requires CAP_BPF/CAP_SYS_ADMIN): %v", err)
		}
		t.Fatalf("kernel BPF verifier rejected RST guard program: %v", err)
	}
	defer prog.Close()

	// Minimal Linux struct __sk_buff prefix matching kernel BPF_PROG_TEST_RUN context layout.
	type skBuffCtx struct {
		Len  uint32
		Type uint32
		Mark uint32
		_    [20]uint32
	}

	runKernel := func(name string, pkt []byte, mark uint32, want uint32) {
		t.Helper()
		ctxIn := skBuffCtx{Len: uint32(len(pkt)), Mark: mark}
		ret, err := prog.Run(&ciliumebpf.RunOptions{
			Data:    pkt,
			Context: &ctxIn,
		})
		if err != nil {
			t.Fatalf("%s: prog.Run failed: %v", name, err)
		}
		if ret != want {
			t.Fatalf("%s: kernel prog.Run verdict = %d, want %d", name, ret, want)
		}
	}

	runKernel("kernel_v4_rst", buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, 0x04, 5, 0x4000, 6), 0, TCActShot)
	runKernel("kernel_v6_rst", buildIPv6TCPFrame("2001:db8:ff::1", "2001:db8:1::beef", 51234, tunnelPort, 0x04, 6), 0, TCActShot)
	runKernel("kernel_marked_rst", buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, 0x04, 5, 0x4000, 6), DefaultTunnelSocketMark, TCActOK)
	runKernel("kernel_non_rst_pa", buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 51234, tunnelPort, 0x18, 5, 0x4000, 6), 0, TCActOK)
	runKernel("kernel_ssh_rst", buildIPv4TCPFrame("203.0.113.5", "198.51.100.200", 22, 55000, 0x04, 5, 0x4000, 6), 0, TCActOK)
}

func TestGuard_NilCloseIdempotent(t *testing.T) {
	var g *Guard
	if err := g.Close(); err != nil {
		t.Fatalf("nil Guard.Close returned error: %v", err)
	}
	if _, err := AttachTCX("", GuardConfig{TunnelPort: 9443}); err == nil {
		t.Fatal("expected error for empty interface name")
	}
	_ = asm.R0 // keep asm import explicit
	_ = fmt.Sprint(DefaultTunnelSocketMark)
}
