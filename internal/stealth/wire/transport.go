package wire

import (
	"context"
	"net/netip"

	"paqet/internal/stealth/tcpstate"
)

// TunnelSocketMark is the SO_MARK tag ("PQET" = 0x50514554) applied to
// AFPacketTransport's raw TX socket so the eBPF TC Egress Zero-RST Guard
// immediately recognizes and passes paqet-ir's own outbound raw packets
// (including ttl_poison decoys and custom-flag segments).
const TunnelSocketMark uint32 = 0x50514554

// RawTransport abstracts raw L2/L3/L4 TCP segment transmission and reception.
// Production Linux builds use AFPacketTransport (pure-Go AF_PACKET TPACKET_V3 + netdisc.LinkSnapshot);
// unit and E2E tests inject an in-memory simulated wire requiring zero privileges.
type RawTransport interface {
	Send(seg tcpstate.Segment) error
	Recv(ctx context.Context) (tcpstate.Segment, error)
	LocalAddr() netip.AddrPort
	Close() error
}

// BatchRawTransport is optionally implemented by high-throughput RawTransports
// (such as Linux AFPacketTransport) to transmit multiple TCP segments in a single
// sendmmsg(2) syscall.
type BatchRawTransport interface {
	RawTransport
	SendBatch(segs []tcpstate.Segment) error
}
