package wire

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"

	"paqet/internal/stealth/tcpstate"
)

const (
	ethHeaderLen  = 14
	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
	tcpHeaderLen  = 20

	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86DD
	etherTypeVLAN = 0x8100
	etherTypeQinQ = 0x88A8

	ipProtoTCP = 6
)

var (
	ErrNotTCPPacket = errors.New("wire: packet does not contain IP+TCP layers")
	ErrInvalidMAC   = errors.New("wire: invalid source or destination MAC address")
)

// EncodeSegmentInto serializes a tcpstate.Segment into dst as a complete Ethernet + IPv4/IPv6 + TCP
// wire frame strictly matching the Ubuntu 24.04/26.04 Linux TCP/IP header profile:
//   - DSCP=0, ECN=0 (TOS=0 / TrafficClass=0, ECE/CWR/NS=0)
//   - IPv4 TTL=64, DF=1, monotonic per-flow IP.Id
//   - IPv6 HopLimit=64, deterministic non-zero 20-bit FlowLabel
//   - Exact Linux TCP option ordering on SYN/SYN-ACK (20B) and data/ACK (12B) segments
//
// When cap(dst) is sufficient for the frame, EncodeSegmentInto performs 0 heap allocations.
func EncodeSegmentInto(dst []byte, srcMAC, dstMAC net.HardwareAddr, seg tcpstate.Segment) ([]byte, error) {
	if len(srcMAC) != 6 || len(dstMAC) != 6 {
		return nil, ErrInvalidMAC
	}
	localIP := seg.Local.Addr().Unmap()
	remoteIP := seg.Remote.Addr().Unmap()
	if !localIP.IsValid() || !remoteIP.IsValid() {
		return nil, errors.New("wire: invalid local or remote IP")
	}
	isV6 := localIP.Is6()
	if isV6 != remoteIP.Is6() {
		return nil, errors.New("wire: mismatched IP address families")
	}

	// Compute exact TCP options length matching Linux kernel profile.
	var optsLen int
	if !seg.Flags.RST {
		if seg.Flags.SYN {
			optsLen = tcpstate.SynOptionsLen // 20B
		} else if seg.HasTS {
			optsLen = tcpstate.DataOptionsLen // 12B
		}
	}

	ipHdrLen := ipv4HeaderLen
	if isV6 {
		ipHdrLen = ipv6HeaderLen
	}
	tcpLen := tcpHeaderLen + optsLen + len(seg.Payload)
	if !isV6 && ipv4HeaderLen+tcpLen > 0xFFFF {
		return nil, errors.New("wire: IPv4 packet exceeds 65535 bytes")
	}
	if isV6 && tcpLen > 0xFFFF {
		return nil, errors.New("wire: IPv6 payload exceeds 65535 bytes")
	}

	totalLen := ethHeaderLen + ipHdrLen + tcpLen
	wireLen := totalLen
	if wireLen < 60 {
		wireLen = 60 // IEEE 802.3 minimum Ethernet frame length (excluding 4B FCS)
	}
	var out []byte
	if cap(dst) >= wireLen {
		out = dst[:wireLen]
	} else {
		out = make([]byte, wireLen)
	}
	if wireLen > totalLen {
		clear(out[totalLen:wireLen])
	}

	// 1. Ethernet header (14 bytes).
	copy(out[0:6], dstMAC)
	copy(out[6:12], srcMAC)
	if isV6 {
		binary.BigEndian.PutUint16(out[12:14], etherTypeIPv6)
	} else {
		binary.BigEndian.PutUint16(out[12:14], etherTypeIPv4)
	}

	// 2. IP header (20B IPv4 or 40B IPv6) + TCP pseudo-header checksum accumulator.
	var pseudoSum uint32
	if !isV6 {
		ip := out[ethHeaderLen : ethHeaderLen+ipv4HeaderLen]
		src4 := localIP.As4()
		dst4 := remoteIP.As4()

		ttl := seg.IPv4TTL
		if ttl == 0 {
			ttl = tcpstate.LinuxTTL
		}
		var fragField uint16
		if seg.IPv4DF {
			fragField = 0x4000
		}
		ipTotalLen := uint16(ipv4HeaderLen + tcpLen)

		ip[0] = 0x45 // Version=4, IHL=5
		ip[1] = 0    // Strictly DSCP=0, ECN=0
		binary.BigEndian.PutUint16(ip[2:4], ipTotalLen)
		binary.BigEndian.PutUint16(ip[4:6], seg.IPv4ID)
		binary.BigEndian.PutUint16(ip[6:8], fragField)
		ip[8] = ttl
		ip[9] = ipProtoTCP
		ip[10] = 0
		ip[11] = 0
		copy(ip[12:16], src4[:])
		copy(ip[16:20], dst4[:])

		// Fast RFC 1071 IPv4 header checksum over 20 bytes.
		csum4 := ipv4HeaderChecksum(ip)
		binary.BigEndian.PutUint16(ip[10:12], csum4)

		// IPv4 TCP pseudo-header sum: srcIP(4) + dstIP(4) + proto(6) + tcpLen.
		pseudoSum = uint32(binary.BigEndian.Uint16(src4[0:2])) +
			uint32(binary.BigEndian.Uint16(src4[2:4])) +
			uint32(binary.BigEndian.Uint16(dst4[0:2])) +
			uint32(binary.BigEndian.Uint16(dst4[2:4])) +
			uint32(ipProtoTCP) +
			uint32(tcpLen)
	} else {
		ip := out[ethHeaderLen : ethHeaderLen+ipv6HeaderLen]
		src16 := localIP.As16()
		dst16 := remoteIP.As16()

		hop := seg.IPv6HopLim
		if hop == 0 {
			hop = tcpstate.LinuxHopLimit
		}
		flowLabel := seg.IPv6Flow & 0x000FFFFF
		if flowLabel == 0 {
			flowLabel = tcpstate.DeriveIPv6FlowLabel(seg.FlowKey())
		}

		// Version=6 (4b), TrafficClass=0 (8b, DSCP=0/ECN=0), FlowLabel (20b).
		binary.BigEndian.PutUint32(ip[0:4], (6<<28)|flowLabel)
		binary.BigEndian.PutUint16(ip[4:6], uint16(tcpLen))
		ip[6] = ipProtoTCP
		ip[7] = hop
		copy(ip[8:24], src16[:])
		copy(ip[24:40], dst16[:])

		// IPv6 TCP pseudo-header sum: srcIP(16) + dstIP(16) + tcpLen(32b) + nextHdr(6).
		pseudoSum = sumBytes16(src16[:]) + sumBytes16(dst16[:]) + uint32(ipProtoTCP) + uint32(tcpLen)
	}

	// 3. TCP header (20B) + exact Linux options + payload.
	tcpOff := ethHeaderLen + ipHdrLen
	tcp := out[tcpOff : tcpOff+tcpLen]

	binary.BigEndian.PutUint16(tcp[0:2], seg.Local.Port())
	binary.BigEndian.PutUint16(tcp[2:4], seg.Remote.Port())
	binary.BigEndian.PutUint32(tcp[4:8], seg.Seq)
	binary.BigEndian.PutUint32(tcp[8:12], seg.Ack)

	dataOffset := uint8((tcpHeaderLen + optsLen) / 4)
	tcp[12] = dataOffset << 4
	if seg.Flags.NS {
		tcp[12] |= 0x01
	}

	var flags uint8
	if seg.Flags.FIN {
		flags |= 0x01
	}
	if seg.Flags.SYN {
		flags |= 0x02
	}
	if seg.Flags.RST {
		flags |= 0x04
	}
	if seg.Flags.PSH {
		flags |= 0x08
	}
	if seg.Flags.ACK {
		flags |= 0x10
	}
	if seg.Flags.URG {
		flags |= 0x20
	}
	if seg.Flags.ECE {
		flags |= 0x40
	}
	if seg.Flags.CWR {
		flags |= 0x80
	}
	tcp[13] = flags

	binary.BigEndian.PutUint16(tcp[14:16], seg.Window)
	tcp[16] = 0 // Checksum placeholder
	tcp[17] = 0
	tcp[18] = 0 // Urgent pointer = 0
	tcp[19] = 0

	if optsLen == tcpstate.SynOptionsLen {
		opt := tcp[20:40]
		// MSS (Kind=2, Len=4)
		opt[0] = tcpstate.TCPOptionKindMSS
		opt[1] = 4
		binary.BigEndian.PutUint16(opt[2:4], seg.MSS)
		// SACK Permitted (Kind=4, Len=2)
		opt[4] = tcpstate.TCPOptionKindSACKPermitted
		opt[5] = 2
		// Timestamps (Kind=8, Len=10)
		opt[6] = tcpstate.TCPOptionKindTimestamps
		opt[7] = 10
		binary.BigEndian.PutUint32(opt[8:12], seg.TSVal)
		binary.BigEndian.PutUint32(opt[12:16], seg.TSEcr)
		// NOP (Kind=1)
		opt[16] = tcpstate.TCPOptionKindNop
		// Window Scale (Kind=3, Len=3)
		opt[17] = tcpstate.TCPOptionKindWindowScale
		opt[18] = 3
		opt[19] = seg.WScale
	} else if optsLen == tcpstate.DataOptionsLen {
		opt := tcp[20:32]
		// NOP, NOP, Timestamps (Kind=8, Len=10)
		opt[0] = tcpstate.TCPOptionKindNop
		opt[1] = tcpstate.TCPOptionKindNop
		opt[2] = tcpstate.TCPOptionKindTimestamps
		opt[3] = 10
		binary.BigEndian.PutUint32(opt[4:8], seg.TSVal)
		binary.BigEndian.PutUint32(opt[8:12], seg.TSEcr)
	}

	if len(seg.Payload) > 0 {
		copy(tcp[tcpHeaderLen+optsLen:], seg.Payload)
	}

	// Fast RFC 1071 TCP checksum (pseudo-header + TCP header + options + payload).
	tcpCsum := finalizeChecksum(pseudoSum + sumBytes(tcp))
	if seg.CorruptTCPChecksum {
		// Flip alternating bits so the checksum is strictly invalid in RFC 1071
		// one's-complement arithmetic (even when tcpCsum is 0x0000 or 0xFFFF).
		tcpCsum ^= 0x5555
	}
	binary.BigEndian.PutUint16(tcp[16:18], tcpCsum)

	return out, nil
}

// VerifyTCPChecksum validates the RFC 1071 TCP checksum of a raw Ethernet + IPv4/IPv6 + TCP frame
// with zero heap allocations. Returns false for non-TCP frames, truncated frames, or corrupted checksums.
func VerifyTCPChecksum(raw []byte) bool {
	if len(raw) < ethHeaderLen {
		return false
	}
	etherType := binary.BigEndian.Uint16(raw[12:14])
	off := ethHeaderLen
	for (etherType == etherTypeVLAN || etherType == etherTypeQinQ) && off+4 <= len(raw) {
		etherType = binary.BigEndian.Uint16(raw[off+2 : off+4])
		off += 4
	}

	var (
		pseudoSum uint32
		tcpData   []byte
	)
	switch etherType {
	case etherTypeIPv4:
		if off+ipv4HeaderLen > len(raw) {
			return false
		}
		ip := raw[off:]
		if ip[0]>>4 != 4 || ip[9] != ipProtoTCP {
			return false
		}
		ihl := int(ip[0]&0x0F) * 4
		totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
		if ihl < ipv4HeaderLen || totalLen < ihl || off+totalLen > len(raw) {
			return false
		}
		tcpData = ip[ihl:totalLen]
		if len(tcpData) < tcpHeaderLen {
			return false
		}
		pseudoSum = uint32(binary.BigEndian.Uint16(ip[12:14])) +
			uint32(binary.BigEndian.Uint16(ip[14:16])) +
			uint32(binary.BigEndian.Uint16(ip[16:18])) +
			uint32(binary.BigEndian.Uint16(ip[18:20])) +
			uint32(ipProtoTCP) +
			uint32(len(tcpData))
	case etherTypeIPv6:
		if off+ipv6HeaderLen > len(raw) {
			return false
		}
		ip := raw[off:]
		if ip[0]>>4 != 6 || ip[6] != ipProtoTCP {
			return false
		}
		payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
		if off+ipv6HeaderLen+payloadLen > len(raw) || payloadLen < tcpHeaderLen {
			return false
		}
		tcpData = ip[ipv6HeaderLen : ipv6HeaderLen+payloadLen]
		pseudoSum = sumBytes16(ip[8:24]) + sumBytes16(ip[24:40]) + uint32(ipProtoTCP) + uint32(len(tcpData))
	default:
		return false
	}

	return finalizeChecksum(pseudoSum+sumBytes(tcpData)) == 0
}

// DecodeSegment parses a raw Ethernet + IPv4/IPv6 + TCP wire frame into a tcpstate.Segment
// without gopacket or heap allocations (when payloadBuf has capacity >= len(payload) or payload is empty).
//
// In the returned Segment (matching SegmentDecoder.Decode):
//   - Local  = destination IP:port (our NIC)
//   - Remote = source IP:port (the peer)
func DecodeSegment(raw []byte, payloadBuf []byte) (tcpstate.Segment, error) {
	if len(raw) < ethHeaderLen {
		return tcpstate.Segment{}, ErrNotTCPPacket
	}

	etherType := binary.BigEndian.Uint16(raw[12:14])
	off := ethHeaderLen

	// Skip optional 802.1Q / 802.1ad VLAN tags if present on raw socket.
	for (etherType == etherTypeVLAN || etherType == etherTypeQinQ) && off+4 <= len(raw) {
		etherType = binary.BigEndian.Uint16(raw[off+2 : off+4])
		off += 4
	}

	var (
		seg     tcpstate.Segment
		srcIP   netip.Addr
		dstIP   netip.Addr
		tcpData []byte
	)

	switch etherType {
	case etherTypeIPv4:
		if off+ipv4HeaderLen > len(raw) {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		ip := raw[off:]
		if ip[0]>>4 != 4 {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		ihl := int(ip[0]&0x0F) * 4
		if ihl < ipv4HeaderLen || off+ihl > len(raw) {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		if ip[9] != ipProtoTCP {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
		if totalLen < ihl || off+totalLen > len(raw) {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		var s4, d4 [4]byte
		copy(s4[:], ip[12:16])
		copy(d4[:], ip[16:20])
		srcIP = netip.AddrFrom4(s4)
		dstIP = netip.AddrFrom4(d4)

		seg.IPv4TOS = ip[1]
		seg.IPv4ID = binary.BigEndian.Uint16(ip[4:6])
		seg.IPv4DF = ip[6]&0x40 != 0
		seg.IPv4TTL = ip[8]

		// Strictly honor IPv4 TotalLength so Ethernet trailing padding is ignored.
		tcpData = ip[ihl:totalLen]

	case etherTypeIPv6:
		if off+ipv6HeaderLen > len(raw) {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		ip := raw[off:]
		vtf := binary.BigEndian.Uint32(ip[0:4])
		if vtf>>28 != 6 {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		if ip[6] != ipProtoTCP {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		payloadLen := int(binary.BigEndian.Uint16(ip[4:6]))
		if off+ipv6HeaderLen+payloadLen > len(raw) {
			return tcpstate.Segment{}, ErrNotTCPPacket
		}
		var s16, d16 [16]byte
		copy(s16[:], ip[8:24])
		copy(d16[:], ip[24:40])
		srcIP = netip.AddrFrom16(s16).Unmap()
		dstIP = netip.AddrFrom16(d16).Unmap()

		seg.IPv6TC = uint8((vtf >> 20) & 0xFF)
		seg.IPv6Flow = vtf & 0x000FFFFF
		seg.IPv6HopLim = ip[7]

		tcpData = ip[ipv6HeaderLen : ipv6HeaderLen+payloadLen]

	default:
		return tcpstate.Segment{}, ErrNotTCPPacket
	}

	if len(tcpData) < tcpHeaderLen {
		return tcpstate.Segment{}, ErrNotTCPPacket
	}

	srcPort := binary.BigEndian.Uint16(tcpData[0:2])
	dstPort := binary.BigEndian.Uint16(tcpData[2:4])
	seg.Seq = binary.BigEndian.Uint32(tcpData[4:8])
	seg.Ack = binary.BigEndian.Uint32(tcpData[8:12])

	dataOff := int(tcpData[12]>>4) * 4
	if dataOff < tcpHeaderLen || dataOff > len(tcpData) {
		return tcpstate.Segment{}, ErrNotTCPPacket
	}

	flags := tcpData[13]
	seg.Flags = tcpstate.TCPFlags{
		FIN: flags&0x01 != 0,
		SYN: flags&0x02 != 0,
		RST: flags&0x04 != 0,
		PSH: flags&0x08 != 0,
		ACK: flags&0x10 != 0,
		URG: flags&0x20 != 0,
		ECE: flags&0x40 != 0,
		CWR: flags&0x80 != 0,
		NS:  tcpData[12]&0x01 != 0,
	}
	seg.Window = binary.BigEndian.Uint16(tcpData[14:16])

	if dataOff > tcpHeaderLen {
		opts := tcpstate.DecodeTCPOptions(tcpData[tcpHeaderLen:dataOff])
		seg.MSS = opts.MSS
		seg.WScale = opts.WScale
		seg.SACKOK = opts.SACKOK
		seg.HasTS = opts.HasTS
		seg.TSVal = opts.TSVal
		seg.TSEcr = opts.TSEcr
	}

	payload := tcpData[dataOff:]
	if len(payload) > 0 {
		if cap(payloadBuf) >= len(payload) {
			seg.Payload = payloadBuf[:len(payload)]
		} else {
			seg.Payload = make([]byte, len(payload))
		}
		copy(seg.Payload, payload)
	}

	seg.Local = netip.AddrPortFrom(dstIP, dstPort)
	seg.Remote = netip.AddrPortFrom(srcIP, srcPort)
	return seg, nil
}

// ipv4HeaderChecksum computes the RFC 1071 checksum over a 20-byte IPv4 header
// (assuming bytes 10..11 are zero).
func ipv4HeaderChecksum(h []byte) uint16 {
	_ = h[19]
	var sum uint32
	sum += uint32(h[0])<<8 | uint32(h[1])
	sum += uint32(h[2])<<8 | uint32(h[3])
	sum += uint32(h[4])<<8 | uint32(h[5])
	sum += uint32(h[6])<<8 | uint32(h[7])
	sum += uint32(h[8])<<8 | uint32(h[9])
	// skip checksum bytes h[10:12] (zero)
	sum += uint32(h[12])<<8 | uint32(h[13])
	sum += uint32(h[14])<<8 | uint32(h[15])
	sum += uint32(h[16])<<8 | uint32(h[17])
	sum += uint32(h[18])<<8 | uint32(h[19])
	return finalizeChecksum(sum)
}

func sumBytes16(b []byte) uint32 {
	_ = b[15]
	return uint32(binary.BigEndian.Uint16(b[0:2])) +
		uint32(binary.BigEndian.Uint16(b[2:4])) +
		uint32(binary.BigEndian.Uint16(b[4:6])) +
		uint32(binary.BigEndian.Uint16(b[6:8])) +
		uint32(binary.BigEndian.Uint16(b[8:10])) +
		uint32(binary.BigEndian.Uint16(b[10:12])) +
		uint32(binary.BigEndian.Uint16(b[12:14])) +
		uint32(binary.BigEndian.Uint16(b[14:16]))
}

// sumBytes accumulates big-endian 16-bit words using 64-bit chunks for high throughput.
func sumBytes(b []byte) uint32 {
	var sum uint64
	i := 0
	n := len(b)
	for i+8 <= n {
		w := binary.BigEndian.Uint64(b[i : i+8])
		sum += (w >> 48) & 0xFFFF
		sum += (w >> 32) & 0xFFFF
		sum += (w >> 16) & 0xFFFF
		sum += w & 0xFFFF
		i += 8
	}
	for i+2 <= n {
		sum += uint64(binary.BigEndian.Uint16(b[i : i+2]))
		i += 2
	}
	if i < n {
		sum += uint64(b[i]) << 8
	}
	// Fold 64-bit sum into 32-bit without losing carries.
	for sum > 0xFFFFFFFF {
		sum = (sum & 0xFFFFFFFF) + (sum >> 32)
	}
	return uint32(sum)
}

func finalizeChecksum(sum uint32) uint16 {
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
