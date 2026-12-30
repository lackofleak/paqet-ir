//go:build linux

package wire

// PcapTransportOptions is a backward-compatible alias for AFPacketTransportOptions.
// As of Phase 2 (v2.0), Linux raw packet I/O uses pure-Go AF_PACKET (TPACKET_V3 RX +
// sendmmsg TX) and pure-Go Classic BPF with zero libpcap / CGo dependency.
type PcapTransportOptions = AFPacketTransportOptions

// PcapTransport is a backward-compatible alias for AFPacketTransport.
type PcapTransport = AFPacketTransport

// NewPcapTransport opens a pure-Go Linux AFPacketTransport with TPACKET_V3 RX ring,
// sendmmsg TX batching, and strictly scoped Classic BPF filtering (zero libpcap/CGo).
func NewPcapTransport(opts PcapTransportOptions) (*PcapTransport, error) {
	return NewAFPacketTransport(opts)
}
