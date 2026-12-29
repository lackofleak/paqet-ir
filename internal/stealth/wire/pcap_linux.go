//go:build linux

package wire

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcap"

	"paqet/internal/bpf"
	"paqet/internal/netdisc"
	"paqet/internal/stealth/tcpstate"
)

const (
	defaultTxSockbuf   = 256 * 1024
	defaultRxSockbuf   = 4 * 1024 * 1024
	defaultRxSnapLen   = 65536
	defaultReadTimeout = 50 * time.Millisecond
)

// PcapTransportOptions configures a Linux libpcap-backed RawTransport.
type PcapTransportOptions struct {
	InitialSnapshot netdisc.LinkSnapshot
	SnapshotUpdates <-chan netdisc.LinkSnapshot // Optional live updates from netdisc.Watcher
	FilterOptions   bpf.FilterOptions
	LocalIP         netip.Addr // Optional explicit local IP (e.g., rotated IPv6 /64 address)
	LocalPort       uint16     // 0 => random ephemeral port [32768, 65535]
	PreferIPv6      bool
	RxSockbuf       int
	TxSockbuf       int
	ReadTimeout     time.Duration
}

// PcapTransport implements RawTransport over Linux libpcap TX/RX handles with:
//   - Dynamic L2/L3 snapshots from internal/netdisc (zero static MACs)
//   - Strict peer+port scoped BPF filters from internal/bpf
//   - Full TCP control + data segment exposure (no discarding zero-payload packets)
//   - Leak-free pcap.Handle error cleanup
type PcapTransport struct {
	txHandle *pcap.Handle
	rxHandle *pcap.Handle
	writeMu  sync.Mutex
	readMu   sync.Mutex

	snap       atomic.Pointer[netdisc.LinkSnapshot]
	localIP    netip.Addr
	localPort  uint16
	preferIPv6 bool

	bufPool sync.Pool
	decPool sync.Pool

	closed atomic.Bool
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewPcapTransport opens TX and RX pcap handles on the discovered NIC and installs
// the strictly scoped BPF filter from internal/bpf.
func NewPcapTransport(opts PcapTransportOptions) (*PcapTransport, error) {
	iface := opts.InitialSnapshot.InterfaceName
	if iface == "" {
		return nil, errors.New("wire: initial LinkSnapshot has empty interface name")
	}

	rxFilter, err := bpf.BuildRxFilter(opts.FilterOptions)
	if err != nil {
		return nil, fmt.Errorf("wire: build rx bpf filter: %w", err)
	}

	localPort := opts.LocalPort
	if localPort == 0 {
		localPort = randomEphemeralPort()
	}

	txSockbuf := opts.TxSockbuf
	if txSockbuf <= 0 {
		txSockbuf = defaultTxSockbuf
	}
	rxSockbuf := opts.RxSockbuf
	if rxSockbuf <= 0 {
		rxSockbuf = defaultRxSockbuf
	}
	readTimeout := opts.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = defaultReadTimeout
	}

	txHandle, err := openPcapHandle(iface, txSockbuf, 128, pcap.BlockForever)
	if err != nil {
		return nil, fmt.Errorf("wire: open tx pcap handle on %q: %w", iface, err)
	}
	if err := txHandle.SetDirection(pcap.DirectionOut); err != nil {
		txHandle.Close()
		return nil, fmt.Errorf("wire: tx SetDirection(out) on %q: %w", iface, err)
	}
	if err := txHandle.SetBPFFilter("less 0"); err != nil {
		txHandle.Close()
		return nil, fmt.Errorf("wire: tx SetBPFFilter on %q: %w", iface, err)
	}

	rxHandle, err := openPcapHandle(iface, rxSockbuf, defaultRxSnapLen, readTimeout)
	if err != nil {
		txHandle.Close()
		return nil, fmt.Errorf("wire: open rx pcap handle on %q: %w", iface, err)
	}
	if err := rxHandle.SetDirection(pcap.DirectionIn); err != nil {
		rxHandle.Close()
		txHandle.Close()
		return nil, fmt.Errorf("wire: rx SetDirection(in) on %q: %w", iface, err)
	}
	if err := rxHandle.SetBPFFilter(rxFilter); err != nil {
		rxHandle.Close()
		txHandle.Close()
		return nil, fmt.Errorf("wire: rx SetBPFFilter(%q) on %q: %w", rxFilter, iface, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t := &PcapTransport{
		txHandle:   txHandle,
		rxHandle:   rxHandle,
		localIP:    opts.LocalIP.Unmap(),
		localPort:  localPort,
		preferIPv6: opts.PreferIPv6,
		cancel:     cancel,
		bufPool: sync.Pool{
			New: func() any { return gopacket.NewSerializeBuffer() },
		},
		decPool: sync.Pool{
			New: func() any { return NewSegmentDecoder() },
		},
	}

	initialCopy := opts.InitialSnapshot.Clone()
	t.snap.Store(&initialCopy)

	if opts.SnapshotUpdates != nil {
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case next, ok := <-opts.SnapshotUpdates:
					if !ok {
						return
					}
					t.UpdateSnapshot(next)
				}
			}
		}()
	}

	return t, nil
}

func openPcapHandle(ifaceName string, sockbuf, snapLen int, timeout time.Duration) (*pcap.Handle, error) {
	inactive, err := pcap.NewInactiveHandle(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("new inactive handle: %w", err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetBufferSize(sockbuf); err != nil {
		return nil, fmt.Errorf("set buffer size %d: %w", sockbuf, err)
	}
	if err := inactive.SetSnapLen(snapLen); err != nil {
		return nil, fmt.Errorf("set snaplen %d: %w", snapLen, err)
	}
	if err := inactive.SetPromisc(false); err != nil {
		return nil, fmt.Errorf("set promisc false: %w", err)
	}
	if err := inactive.SetTimeout(timeout); err != nil {
		return nil, fmt.Errorf("set timeout %s: %w", timeout, err)
	}
	if err := inactive.SetImmediateMode(true); err != nil {
		return nil, fmt.Errorf("set immediate mode: %w", err)
	}
	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("activate handle: %w", err)
	}
	return handle, nil
}

// UpdateSnapshot atomically updates the L2/L3 gateway MAC & local IP topology snapshot.
func (t *PcapTransport) UpdateSnapshot(snap netdisc.LinkSnapshot) {
	cp := snap.Clone()
	t.snap.Store(&cp)
}

// LocalAddr returns the primary local IP and bound port from the latest LinkSnapshot
// (or the explicit LocalIP override when configured, e.g., for IPv6 /64 rotation).
func (t *PcapTransport) LocalAddr() netip.AddrPort {
	if t.localIP.IsValid() {
		return netip.AddrPortFrom(t.localIP, t.localPort)
	}
	s := t.snap.Load()
	if s == nil {
		return netip.AddrPort{}
	}
	if t.preferIPv6 && s.IPv6 != nil && s.IPv6.LocalIP.IsValid() {
		return netip.AddrPortFrom(s.IPv6.LocalIP.Unmap(), t.localPort)
	}
	if s.IPv4 != nil && s.IPv4.LocalIP.IsValid() {
		return netip.AddrPortFrom(s.IPv4.LocalIP.Unmap(), t.localPort)
	}
	if s.IPv6 != nil && s.IPv6.LocalIP.IsValid() {
		return netip.AddrPortFrom(s.IPv6.LocalIP.Unmap(), t.localPort)
	}
	return netip.AddrPort{}
}

// Send serializes seg with the latest dynamic local/gateway MACs and injects it via libpcap.
func (t *PcapTransport) Send(seg tcpstate.Segment) error {
	if t.closed.Load() {
		return tcpstate.ErrClosed
	}

	s := t.snap.Load()
	if s == nil {
		return errors.New("wire: missing LinkSnapshot")
	}

	var srcMAC, dstMAC net.HardwareAddr
	if seg.Remote.Addr().Unmap().Is6() {
		if s.IPv6 == nil {
			return errors.New("wire: IPv6 topology unavailable in LinkSnapshot")
		}
		srcMAC = s.IPv6.LocalMAC
		dstMAC = s.IPv6.GatewayMAC
		if !seg.Local.IsValid() {
			seg.Local = netip.AddrPortFrom(s.IPv6.LocalIP.Unmap(), t.localPort)
		}
	} else {
		if s.IPv4 == nil {
			return errors.New("wire: IPv4 topology unavailable in LinkSnapshot")
		}
		srcMAC = s.IPv4.LocalMAC
		dstMAC = s.IPv4.GatewayMAC
		if !seg.Local.IsValid() {
			seg.Local = netip.AddrPortFrom(s.IPv4.LocalIP.Unmap(), t.localPort)
		}
	}
	if len(srcMAC) == 0 {
		srcMAC = s.LocalMAC
	}

	buf := t.bufPool.Get().(gopacket.SerializeBuffer)
	defer t.bufPool.Put(buf)

	frame, err := EncodeEthernetSegment(buf, srcMAC, dstMAC, seg)
	if err != nil {
		return err
	}

	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.closed.Load() {
		return tcpstate.ErrClosed
	}
	return t.txHandle.WritePacketData(frame)
}

// Recv blocks until the next inbound TCP segment arrives (including zero-payload SYN,
// SYN-ACK, pure ACK, FIN, and RST segments) or ctx/transport is closed.
func (t *PcapTransport) Recv(ctx context.Context) (tcpstate.Segment, error) {
	dec := t.decPool.Get().(*SegmentDecoder)
	defer t.decPool.Put(dec)

	for {
		if t.closed.Load() {
			return tcpstate.Segment{}, tcpstate.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return tcpstate.Segment{}, err
		}

		t.readMu.Lock()
		if t.closed.Load() {
			t.readMu.Unlock()
			return tcpstate.Segment{}, tcpstate.ErrClosed
		}
		zdata, _, err := t.rxHandle.ZeroCopyReadPacketData()
		t.readMu.Unlock()

		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				continue
			}
			if t.closed.Load() {
				return tcpstate.Segment{}, tcpstate.ErrClosed
			}
			return tcpstate.Segment{}, err
		}

		seg, decErr := dec.Decode(zdata)
		if decErr != nil {
			continue
		}
		return seg, nil
	}
}

// Close closes both libpcap handles and stops the snapshot updater goroutine.
func (t *PcapTransport) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	t.cancel()
	t.wg.Wait()

	t.writeMu.Lock()
	if t.txHandle != nil {
		t.txHandle.Close()
		t.txHandle = nil
	}
	t.writeMu.Unlock()

	t.readMu.Lock()
	if t.rxHandle != nil {
		t.rxHandle.Close()
		t.rxHandle = nil
	}
	t.readMu.Unlock()
	return nil
}

func randomEphemeralPort() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return 32768 + (binary.BigEndian.Uint16(b[:]) % 32768)
}
