//go:build linux

package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

const (
	// Linux kernel classic BPF ancillary data offsets (linux/filter.h).
	skfAdOff     uint32 = 0xfffff000 // -0x1000
	skfAdPkttype uint32 = 4          // SKF_AD_PKTTYPE

	bpfSnapLen uint32 = 0x00040000 // 262144 bytes (covers max GRO/jumbo frames)

	ethTypeIPv4 uint32 = 0x0800
	ethTypeIPv6 uint32 = 0x86DD
	ipProtoTCP  uint32 = 6
	tcpFlagRST  uint32 = 0x04
)

type asmInsn struct {
	code    uint16
	k       uint32
	jtLabel string
	jfLabel string
	jmpAbs  bool
}

type bpfAssembler struct {
	insns  []asmInsn
	labels map[string]int
}

func newBPFAssembler() *bpfAssembler {
	return &bpfAssembler{
		insns:  make([]asmInsn, 0, 64),
		labels: make(map[string]int, 16),
	}
}

func (a *bpfAssembler) label(name string) {
	a.labels[name] = len(a.insns)
}

func (a *bpfAssembler) emit(code uint16, k uint32) {
	a.insns = append(a.insns, asmInsn{code: code, k: k})
}

func (a *bpfAssembler) jmp(target string) {
	a.insns = append(a.insns, asmInsn{
		code:    unix.BPF_JMP | unix.BPF_JA,
		jtLabel: target,
		jmpAbs:  true,
	})
}

func (a *bpfAssembler) jeq(k uint32, jtLabel, jfLabel string) {
	a.insns = append(a.insns, asmInsn{
		code:    unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K,
		k:       k,
		jtLabel: jtLabel,
		jfLabel: jfLabel,
	})
}

func (a *bpfAssembler) jset(k uint32, jtLabel, jfLabel string) {
	a.insns = append(a.insns, asmInsn{
		code:    unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K,
		k:       k,
		jtLabel: jtLabel,
		jfLabel: jfLabel,
	})
}

func (a *bpfAssembler) finalize() ([]unix.SockFilter, error) {
	out := make([]unix.SockFilter, len(a.insns))
	for i, ins := range a.insns {
		sf := unix.SockFilter{
			Code: ins.code,
			K:    ins.k,
		}
		if ins.jmpAbs {
			tgt, ok := a.labels[ins.jtLabel]
			if !ok {
				return nil, fmt.Errorf("bpf: unknown jump label %q", ins.jtLabel)
			}
			delta := tgt - (i + 1)
			if delta < 0 {
				return nil, fmt.Errorf("bpf: backward jump to %q (%d)", ins.jtLabel, delta)
			}
			sf.K = uint32(delta)
		} else {
			if ins.jtLabel != "" {
				tgt, ok := a.labels[ins.jtLabel]
				if !ok {
					return nil, fmt.Errorf("bpf: unknown jt label %q", ins.jtLabel)
				}
				delta := tgt - (i + 1)
				if delta < 0 || delta > 255 {
					return nil, fmt.Errorf("bpf: jt offset out of range for %q (%d)", ins.jtLabel, delta)
				}
				sf.Jt = uint8(delta)
			}
			if ins.jfLabel != "" {
				tgt, ok := a.labels[ins.jfLabel]
				if !ok {
					return nil, fmt.Errorf("bpf: unknown jf label %q", ins.jfLabel)
				}
				delta := tgt - (i + 1)
				if delta < 0 || delta > 255 {
					return nil, fmt.Errorf("bpf: jf offset out of range for %q (%d)", ins.jfLabel, delta)
				}
				sf.Jf = uint8(delta)
			}
		}
		out[i] = sf
	}
	return out, nil
}

// CompileRejectAllFilter returns a 1-instruction classic BPF program that rejects every packet
// (suitable for TX-only AF_PACKET sockets).
func CompileRejectAllFilter() []unix.SockFilter {
	return []unix.SockFilter{
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
}

// CompileRxFilter compiles FilterOptions into pure-Go Linux classic BPF bytecode
// for an AF_PACKET (SOCK_RAW, Ethernet) RX socket, requiring zero libpcap/CGo.
//
// Semantics strictly match BuildRxFilter + pcap.DirectionIn:
//   - Drops PACKET_OUTGOING frames via SKF_AD_OFF + SKF_AD_PKTTYPE.
//   - Accepts ONLY inbound IPv4/IPv6 TCP packets from configured peer IP(s) / IPv6 rotation CIDR
//     on the role-scoped tunnel port (Kharej: dst port; Iran: src port).
func CompileRxFilter(opts FilterOptions) ([]unix.SockFilter, error) {
	return compileFilter(opts, false)
}

// CompileCanaryFilter compiles FilterOptions into pure-Go Linux classic BPF bytecode
// for the outbound RST-leak canary AF_PACKET socket, requiring zero libpcap/CGo.
//
// Semantics strictly match BuildCanaryFilter + pcap.DirectionOut:
//   - Accepts ONLY PACKET_OUTGOING frames via SKF_AD_OFF + SKF_AD_PKTTYPE.
//   - Matches ONLY outbound IPv4/IPv6 TCP packets with the RST flag set (0x04)
//     targeting configured peer IP(s) / IPv6 rotation CIDR on the role-scoped tunnel port.
func CompileCanaryFilter(opts FilterOptions) ([]unix.SockFilter, error) {
	return compileFilter(opts, true)
}

func compileFilter(opts FilterOptions, isCanary bool) ([]unix.SockFilter, error) {
	v4, v6, cidr6, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}

	hasV4 := v4.IsValid()
	includeCIDR := opts.Role == RoleKharej && cidr6.IsValid()
	hasV6 := v6.IsValid() || includeCIDR
	if !hasV4 && !hasV6 {
		return nil, errors.New("bpf: at least one peer IP (peer_ipv4 or peer_ipv6) is required")
	}

	// Determine TCP port byte offset inside TCP header (0 = src port, 2 = dst port).
	var portOff uint32
	if !isCanary {
		if opts.Role == RoleKharej {
			portOff = 2 // inbound to Kharej: dst port == tunnel_port
		} else {
			portOff = 0 // inbound to Iran: src port == tunnel_port
		}
	} else {
		if opts.Role == RoleKharej {
			portOff = 0 // outbound from Kharej: src port == tunnel_port
		} else {
			portOff = 2 // outbound from Iran: dst port == tunnel_port
		}
	}

	a := newBPFAssembler()

	// 1. Packet direction filter via Linux kernel SKF_AD_PKTTYPE ancillary load.
	a.emit(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, skfAdOff+skfAdPkttype)
	if !isCanary {
		// Inbound only: reject PACKET_OUTGOING.
		a.jeq(unix.PACKET_OUTGOING, "reject", "")
	} else {
		// Outbound only: reject anything != PACKET_OUTGOING.
		a.jeq(unix.PACKET_OUTGOING, "", "reject")
	}

	// 2. Dispatch by Ethernet EtherType at byte offset 12.
	a.emit(unix.BPF_LD|unix.BPF_H|unix.BPF_ABS, 12)
	if hasV4 && hasV6 {
		a.jeq(ethTypeIPv4, "check_v4", "")
		a.jeq(ethTypeIPv6, "check_v6", "reject")
	} else if hasV4 {
		a.jeq(ethTypeIPv4, "check_v4", "reject")
	} else {
		a.jeq(ethTypeIPv6, "check_v6", "reject")
	}

	// 3. IPv4 TCP match block.
	if hasV4 {
		a.label("check_v4")
		// IPv4 protocol == TCP (offset 14 + 9 = 23).
		a.emit(unix.BPF_LD|unix.BPF_B|unix.BPF_ABS, 23)
		a.jeq(ipProtoTCP, "", "reject")

		// Reject non-first IPv4 fragments (flags+fragOff at offset 14 + 6 = 20, mask 0x1fff).
		a.emit(unix.BPF_LD|unix.BPF_H|unix.BPF_ABS, 20)
		a.jset(0x1fff, "reject", "")

		// IPv4 src IP (offset 26) for RX, or dst IP (offset 30) for Canary.
		ipOff := uint32(26)
		if isCanary {
			ipOff = 30
		}
		v4Bytes := v4.As4()
		a.emit(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, ipOff)
		a.jeq(binary.BigEndian.Uint32(v4Bytes[:]), "", "reject")

		// X = IPv4 header length in bytes = 4 * (pkt[14] & 0x0f).
		a.emit(unix.BPF_LDX|unix.BPF_B|unix.BPF_MSH, 14)

		// TCP port at offset 14 + X + portOff.
		a.emit(unix.BPF_LD|unix.BPF_H|unix.BPF_IND, 14+portOff)
		a.jeq(uint32(opts.TunnelPort), "", "reject")

		if isCanary {
			// TCP flags byte at offset 14 + X + 13 = 27 + X; require RST bit (0x04).
			a.emit(unix.BPF_LD|unix.BPF_B|unix.BPF_IND, 27)
			a.jset(tcpFlagRST, "accept", "reject")
		} else {
			a.jmp("accept")
		}
	}

	// 4. IPv6 TCP match block (40-byte base header, Next Header == 6).
	if hasV6 {
		a.label("check_v6")
		// IPv6 Next Header == TCP (offset 14 + 6 = 20).
		a.emit(unix.BPF_LD|unix.BPF_B|unix.BPF_ABS, 20)
		a.jeq(ipProtoTCP, "", "reject")

		// TCP port at fixed offset 14 + 40 + portOff = 54 + portOff.
		a.emit(unix.BPF_LD|unix.BPF_H|unix.BPF_ABS, 54+portOff)
		a.jeq(uint32(opts.TunnelPort), "", "reject")

		if isCanary {
			// TCP flags byte at offset 14 + 40 + 13 = 67; require RST bit (0x04).
			a.emit(unix.BPF_LD|unix.BPF_B|unix.BPF_ABS, 67)
			a.jset(tcpFlagRST, "", "reject")
		}

		// IPv6 src IP (offset 14 + 8 = 22) for RX, or dst IP (offset 14 + 24 = 38) for Canary.
		ip6Off := uint32(22)
		if isCanary {
			ip6Off = 38
		}

		if includeCIDR {
			masked := cidr6.Masked()
			if !v6.IsValid() || masked.Contains(v6) {
				emitIPv6PrefixMatch(a, ip6Off, masked, "accept", "reject")
			} else {
				emitIPv6HostMatch(a, ip6Off, v6, "accept", "check_v6_cidr")
				a.label("check_v6_cidr")
				emitIPv6PrefixMatch(a, ip6Off, masked, "accept", "reject")
			}
		} else {
			emitIPv6HostMatch(a, ip6Off, v6, "accept", "reject")
		}
	}

	a.label("accept")
	a.emit(unix.BPF_RET|unix.BPF_K, bpfSnapLen)
	a.label("reject")
	a.emit(unix.BPF_RET|unix.BPF_K, 0)

	return a.finalize()
}

func emitIPv6HostMatch(a *bpfAssembler, baseOff uint32, addr netip.Addr, matchLabel, failLabel string) {
	b := addr.As16()
	for i := 0; i < 4; i++ {
		w := binary.BigEndian.Uint32(b[i*4 : i*4+4])
		a.emit(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, baseOff+uint32(i*4))
		if i == 3 {
			a.jeq(w, matchLabel, failLabel)
		} else {
			a.jeq(w, "", failLabel)
		}
	}
}

func emitIPv6PrefixMatch(a *bpfAssembler, baseOff uint32, pfx netip.Prefix, matchLabel, failLabel string) {
	masked := pfx.Masked()
	bits := masked.Bits()
	b := masked.Addr().As16()

	fullWords := bits / 32
	remBits := bits % 32
	totalChecks := fullWords
	if remBits > 0 {
		totalChecks++
	}
	if totalChecks == 0 {
		a.jmp(matchLabel)
		return
	}

	for i := 0; i < fullWords; i++ {
		w := binary.BigEndian.Uint32(b[i*4 : i*4+4])
		a.emit(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, baseOff+uint32(i*4))
		if i == totalChecks-1 {
			a.jeq(w, matchLabel, failLabel)
		} else {
			a.jeq(w, "", failLabel)
		}
	}
	if remBits > 0 {
		mask := uint32(0xFFFFFFFF) << uint(32-remBits)
		w := binary.BigEndian.Uint32(b[fullWords*4:fullWords*4+4]) & mask
		a.emit(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, baseOff+uint32(fullWords*4))
		a.emit(unix.BPF_ALU|unix.BPF_AND|unix.BPF_K, mask)
		a.jeq(w, matchLabel, failLabel)
	}
}
