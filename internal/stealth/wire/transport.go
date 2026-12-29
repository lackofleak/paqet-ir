package wire

import (
	"context"
	"net/netip"

	"paqet/internal/stealth/tcpstate"
)

// RawTransport abstracts raw L2/L3/L4 TCP segment transmission and reception.
// Production Linux builds use PcapTransport (libpcap + netdisc.LinkSnapshot);
// unit and E2E tests inject an in-memory simulated wire requiring zero privileges.
type RawTransport interface {
	Send(seg tcpstate.Segment) error
	Recv(ctx context.Context) (tcpstate.Segment, error)
	LocalAddr() netip.AddrPort
	Close() error
}
