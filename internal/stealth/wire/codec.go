package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"paqet/internal/stealth/tcpstate"
)

var (
	ErrNotTCPPacket = errors.New("wire: packet does not contain IP+TCP layers")
	ErrInvalidMAC   = errors.New("wire: invalid source or destination MAC address")
)

// EncodeEthernetSegment serializes a tcpstate.Segment into an Ethernet + IPv4/IPv6 + TCP
// wire frame strictly adhering to the Ubuntu 24.04/26.04 Linux TCP/IP header profile:
//   - DSCP=0, ECN=0 (TOS=0 / TrafficClass=0)
//   - IPv4 TTL=64, DF=1, monotonic per-flow IP.Id
//   - IPv6 HopLimit=64, deterministic non-zero 20-bit FlowLabel
//   - Exact Linux TCP option ordering on SYN/SYN-ACK and data/ACK segments
func EncodeEthernetSegment(buf gopacket.SerializeBuffer, srcMAC, dstMAC net.HardwareAddr, seg tcpstate.Segment) ([]byte, error) {
	if len(srcMAC) != 6 || len(dstMAC) != 6 {
		return nil, ErrInvalidMAC
	}
	localIP := seg.Local.Addr().Unmap()
	remoteIP := seg.Remote.Addr().Unmap()
	if !localIP.IsValid() || !remoteIP.IsValid() {
		return nil, errors.New("wire: invalid local or remote IP")
	}
	if localIP.Is6() != remoteIP.Is6() {
		return nil, errors.New("wire: mismatched IP address families")
	}

	eth := layers.Ethernet{
		SrcMAC: srcMAC,
		DstMAC: dstMAC,
	}

	tcp := layers.TCP{
		SrcPort: layers.TCPPort(seg.Local.Port()),
		DstPort: layers.TCPPort(seg.Remote.Port()),
		Seq:     seg.Seq,
		Ack:     seg.Ack,
		Window:  seg.Window,
		FIN:     seg.Flags.FIN,
		SYN:     seg.Flags.SYN,
		RST:     seg.Flags.RST,
		PSH:     seg.Flags.PSH,
		ACK:     seg.Flags.ACK,
		URG:     seg.Flags.URG,
		ECE:     seg.Flags.ECE,
		CWR:     seg.Flags.CWR,
		NS:      seg.Flags.NS,
	}

	// Populate TCP options in exact Linux kernel order.
	var (
		optsBuf [5]layers.TCPOption
		mssBuf  [2]byte
		tsBuf   [8]byte
		wsBuf   [1]byte
	)
	opts := optsBuf[:0]
	if !seg.Flags.RST {
		if seg.Flags.SYN {
			binary.BigEndian.PutUint16(mssBuf[:], seg.MSS)
			binary.BigEndian.PutUint32(tsBuf[0:4], seg.TSVal)
			binary.BigEndian.PutUint32(tsBuf[4:8], seg.TSEcr)
			wsBuf[0] = seg.WScale
			opts = append(opts,
				layers.TCPOption{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: mssBuf[:]},
				layers.TCPOption{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2},
				layers.TCPOption{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: tsBuf[:]},
				layers.TCPOption{OptionType: layers.TCPOptionKindNop},
				layers.TCPOption{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3, OptionData: wsBuf[:]},
			)
		} else if seg.HasTS {
			binary.BigEndian.PutUint32(tsBuf[0:4], seg.TSVal)
			binary.BigEndian.PutUint32(tsBuf[4:8], seg.TSEcr)
			opts = append(opts,
				layers.TCPOption{OptionType: layers.TCPOptionKindNop},
				layers.TCPOption{OptionType: layers.TCPOptionKindNop},
				layers.TCPOption{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: tsBuf[:]},
			)
		}
	}
	tcp.Options = opts

	var ipLayer gopacket.SerializableLayer
	if localIP.Is4() {
		ttl := seg.IPv4TTL
		if ttl == 0 {
			ttl = tcpstate.LinuxTTL
		}
		var flags layers.IPv4Flag
		if seg.IPv4DF {
			flags = layers.IPv4DontFragment
		}
		ip4 := layers.IPv4{
			Version:  4,
			IHL:      5,
			TOS:      0, // Strictly DSCP=0, ECN=0
			Id:       seg.IPv4ID,
			Flags:    flags,
			TTL:      ttl,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    net.IP(localIP.AsSlice()),
			DstIP:    net.IP(remoteIP.AsSlice()),
		}
		if err := tcp.SetNetworkLayerForChecksum(&ip4); err != nil {
			return nil, fmt.Errorf("wire: set ipv4 checksum layer: %w", err)
		}
		eth.EthernetType = layers.EthernetTypeIPv4
		ipLayer = &ip4
	} else {
		hop := seg.IPv6HopLim
		if hop == 0 {
			hop = tcpstate.LinuxHopLimit
		}
		flowLabel := seg.IPv6Flow & 0x000FFFFF
		if flowLabel == 0 {
			flowLabel = tcpstate.DeriveIPv6FlowLabel(seg.FlowKey())
		}
		ip6 := layers.IPv6{
			Version:      6,
			TrafficClass: 0, // Strictly DSCP=0, ECN=0
			FlowLabel:    flowLabel,
			HopLimit:     hop,
			NextHeader:   layers.IPProtocolTCP,
			SrcIP:        net.IP(localIP.AsSlice()),
			DstIP:        net.IP(remoteIP.AsSlice()),
		}
		if err := tcp.SetNetworkLayerForChecksum(&ip6); err != nil {
			return nil, fmt.Errorf("wire: set ipv6 checksum layer: %w", err)
		}
		eth.EthernetType = layers.EthernetTypeIPv6
		ipLayer = &ip6
	}

	if err := buf.Clear(); err != nil {
		return nil, err
	}
	serOpts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if len(seg.Payload) > 0 {
		if err := gopacket.SerializeLayers(buf, serOpts, &eth, ipLayer, &tcp, gopacket.Payload(seg.Payload)); err != nil {
			return nil, fmt.Errorf("wire: serialize layers: %w", err)
		}
	} else {
		if err := gopacket.SerializeLayers(buf, serOpts, &eth, ipLayer, &tcp); err != nil {
			return nil, fmt.Errorf("wire: serialize control layers: %w", err)
		}
	}
	out := buf.Bytes()
	if seg.CorruptTCPChecksum {
		tcpOff := ethHeaderLen + ipv4HeaderLen
		if localIP.Is6() {
			tcpOff = ethHeaderLen + ipv6HeaderLen
		}
		if len(out) >= tcpOff+18 {
			out[tcpOff+16] ^= 0x55
			out[tcpOff+17] ^= 0x55
		}
	}
	return out, nil
}

// SegmentDecoder is a reusable gopacket DecodingLayerParser for inbound Ethernet+IP+TCP frames.
type SegmentDecoder struct {
	parser  *gopacket.DecodingLayerParser
	eth     layers.Ethernet
	ip4     layers.IPv4
	ip6     layers.IPv6
	tcp     layers.TCP
	decoded []gopacket.LayerType
}

// NewSegmentDecoder constructs a reusable SegmentDecoder (not safe for concurrent use; pool per worker).
func NewSegmentDecoder() *SegmentDecoder {
	d := &SegmentDecoder{
		decoded: make([]gopacket.LayerType, 0, 4),
	}
	d.parser = gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &d.eth, &d.ip4, &d.ip6, &d.tcp)
	d.parser.IgnoreUnsupported = true
	return d
}

// Decode decodes an inbound Ethernet frame into a tcpstate.Segment (including zero-payload
// SYN, SYN-ACK, pure ACK, FIN, and RST segments). In the returned Segment:
//   - Local  = destination IP:port (our NIC)
//   - Remote = source IP:port (the peer)
func (d *SegmentDecoder) Decode(frame []byte) (tcpstate.Segment, error) {
	d.decoded = d.decoded[:0]
	if err := d.parser.DecodeLayers(frame, &d.decoded); err != nil {
		return tcpstate.Segment{}, ErrNotTCPPacket
	}

	var (
		hasIP   bool
		hasTCP  bool
		srcIP   netip.Addr
		dstIP   netip.Addr
		seg     tcpstate.Segment
	)

	for _, lt := range d.decoded {
		switch lt {
		case layers.LayerTypeIPv4:
			s, ok1 := netip.AddrFromSlice(d.ip4.SrcIP)
			dst, ok2 := netip.AddrFromSlice(d.ip4.DstIP)
			if !ok1 || !ok2 {
				return tcpstate.Segment{}, ErrNotTCPPacket
			}
			srcIP = s.Unmap()
			dstIP = dst.Unmap()
			seg.IPv4ID = d.ip4.Id
			seg.IPv4TTL = d.ip4.TTL
			seg.IPv4DF = d.ip4.Flags&layers.IPv4DontFragment != 0
			seg.IPv4TOS = d.ip4.TOS
			hasIP = true
		case layers.LayerTypeIPv6:
			s, ok1 := netip.AddrFromSlice(d.ip6.SrcIP)
			dst, ok2 := netip.AddrFromSlice(d.ip6.DstIP)
			if !ok1 || !ok2 {
				return tcpstate.Segment{}, ErrNotTCPPacket
			}
			srcIP = s.Unmap()
			dstIP = dst.Unmap()
			seg.IPv6HopLim = d.ip6.HopLimit
			seg.IPv6TC = d.ip6.TrafficClass
			seg.IPv6Flow = d.ip6.FlowLabel
			hasIP = true
		case layers.LayerTypeTCP:
			hasTCP = true
			seg.Seq = d.tcp.Seq
			seg.Ack = d.tcp.Ack
			seg.Window = d.tcp.Window
			seg.Flags = tcpstate.TCPFlags{
				FIN: d.tcp.FIN,
				SYN: d.tcp.SYN,
				RST: d.tcp.RST,
				PSH: d.tcp.PSH,
				ACK: d.tcp.ACK,
				URG: d.tcp.URG,
				ECE: d.tcp.ECE,
				CWR: d.tcp.CWR,
				NS:  d.tcp.NS,
			}
			for _, opt := range d.tcp.Options {
				switch opt.OptionType {
				case layers.TCPOptionKindMSS:
					if len(opt.OptionData) == 2 {
						seg.MSS = binary.BigEndian.Uint16(opt.OptionData)
					}
				case layers.TCPOptionKindWindowScale:
					if len(opt.OptionData) == 1 {
						seg.WScale = opt.OptionData[0]
					}
				case layers.TCPOptionKindSACKPermitted:
					seg.SACKOK = true
				case layers.TCPOptionKindTimestamps:
					if len(opt.OptionData) == 8 {
						seg.HasTS = true
						seg.TSVal = binary.BigEndian.Uint32(opt.OptionData[0:4])
						seg.TSEcr = binary.BigEndian.Uint32(opt.OptionData[4:8])
					}
				}
			}
			if len(d.tcp.Payload) > 0 {
				seg.Payload = make([]byte, len(d.tcp.Payload))
				copy(seg.Payload, d.tcp.Payload)
			}
		}
	}

	if !hasIP || !hasTCP {
		return tcpstate.Segment{}, ErrNotTCPPacket
	}
	seg.Local = netip.AddrPortFrom(dstIP, uint16(d.tcp.DstPort))
	seg.Remote = netip.AddrPortFrom(srcIP, uint16(d.tcp.SrcPort))
	return seg, nil
}
