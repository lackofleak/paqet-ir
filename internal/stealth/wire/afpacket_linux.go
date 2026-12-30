//go:build linux

package wire

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"paqet/internal/bpf"
	"paqet/internal/netdisc"
	"paqet/internal/stealth/tcpstate"
)

const (
	defaultTxSockbuf       = 4 * 1024 * 1024 // 4 MiB SO_SNDBUF for burst-free TX
	defaultRxRingBytes     = 4 * 1024 * 1024 // 4 MiB TPACKET_V3 mmap ring (up to 8 MiB configurable)
	maxRxRingBytes         = 8 * 1024 * 1024
	tpacketBlockSize       = 64 * 1024 // 64 KiB block (multiple of 4 KiB page, fits max GRO packet)
	tpacketFrameSize       = 2048      // TPACKET_V3 minimum alignment hint
	tpacketRetireTimeoutMs = 1         // 1ms block retirement for crisp interactive latency
	defaultPollTimeoutMs   = 25
	defaultFrameBufCap     = 2048
	maxSendBatchSize       = 64
)

// AFPacketTransportOptions configures a pure-Go Linux AF_PACKET (TPACKET_V3 RX + sendmmsg TX) RawTransport.
type AFPacketTransportOptions struct {
	InitialSnapshot netdisc.LinkSnapshot
	SnapshotUpdates <-chan netdisc.LinkSnapshot // Optional live updates from netdisc.Watcher
	FilterOptions   bpf.FilterOptions
	LocalIP         netip.Addr // Optional explicit local IP (e.g., rotated IPv6 /64 address)
	LocalPort       uint16     // 0 => random ephemeral port [32768, 65535]
	PreferIPv6      bool
	RxSockbuf       int // Requested TPACKET_V3 ring size in bytes (4–8 MiB recommended)
	TxSockbuf       int // Requested TX SO_SNDBUF in bytes (default 4 MiB)
	ReadTimeout     time.Duration
}

// mmsghdr matches Linux struct mmsghdr for SYS_SENDMMSG.
type mmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
}

// AFPacketTransport implements RawTransport and BatchRawTransport directly over Linux
// AF_PACKET sockets with zero CGo / libpcap dependencies:
//   - RX: TPACKET_V3 zero-copy mmap ring buffer + pure-Go Classic BPF (SO_ATTACH_FILTER) + eventfd Poll wakeup
//   - TX: Bound AF_PACKET SOCK_RAW socket (protocol=0, zero RX overhead) with 4 MiB SO_SNDBUF,
//     zero-alloc EncodeSegmentInto single Send, and sendmmsg(2) SendBatch.
type AFPacketTransport struct {
	txFD   int
	rxFD   int
	wakeFD int

	ring      []byte
	blockSize uint32
	blockNr   uint32

	// Guarded by readMu (single consumer Recv loop).
	readMu       sync.Mutex
	curBlockIdx  uint32
	curBlockOpen bool
	curPktIdx    uint32
	curNumPkts   uint32
	curPktOff    uint32

	writeMu sync.Mutex

	snap       atomic.Pointer[netdisc.LinkSnapshot]
	localIP    netip.Addr
	localPort  uint16
	preferIPv6 bool
	pollMs     int
	txMarked   bool
	txMarkErr  error

	txBufPool sync.Pool

	closed atomic.Bool
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewAFPacketTransport opens pure-Go Linux AF_PACKET TX and TPACKET_V3 RX sockets on
// the discovered NIC and attaches the strictly scoped pure-Go Classic BPF filter.
func NewAFPacketTransport(opts AFPacketTransportOptions) (*AFPacketTransport, error) {
	ifaceName := opts.InitialSnapshot.InterfaceName
	if ifaceName == "" {
		return nil, errors.New("wire: initial LinkSnapshot has empty interface name")
	}

	ifIndex := opts.InitialSnapshot.InterfaceIndex
	if ifIndex <= 0 {
		ifi, err := net.InterfaceByName(ifaceName)
		if err != nil {
			return nil, fmt.Errorf("wire: lookup interface %q: %w", ifaceName, err)
		}
		ifIndex = ifi.Index
	}

	rxProg, err := bpf.CompileRxFilter(opts.FilterOptions)
	if err != nil {
		return nil, fmt.Errorf("wire: compile rx bpf filter: %w", err)
	}

	localPort := opts.LocalPort
	if localPort == 0 {
		localPort = randomEphemeralPort()
	}

	txSockbuf := opts.TxSockbuf
	if txSockbuf <= 0 {
		txSockbuf = defaultTxSockbuf
	}

	ringBytes := opts.RxSockbuf
	if ringBytes <= 0 {
		ringBytes = defaultRxRingBytes
	}
	if ringBytes < tpacketBlockSize*4 {
		ringBytes = tpacketBlockSize * 4
	}
	if ringBytes > maxRxRingBytes {
		ringBytes = maxRxRingBytes
	}
	blockNr := uint32(ringBytes / tpacketBlockSize)
	if blockNr < 4 {
		blockNr = 4
	}
	actualRingBytes := int(blockNr) * tpacketBlockSize

	pollMs := defaultPollTimeoutMs
	if opts.ReadTimeout > 0 {
		ms := int(opts.ReadTimeout / time.Millisecond)
		if ms >= 1 && ms < pollMs {
			pollMs = ms
		}
	}

	// 1. Open TX AF_PACKET socket with protocol=0 so the kernel delivers ZERO inbound packets to it.
	txFD, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("wire: open tx AF_PACKET on %q: %w", ifaceName, err)
	}
	// Best-effort 4 MiB TX send buffer (try SO_SNDBUFFORCE first for CAP_NET_ADMIN, fall back to SO_SNDBUF).
	if err := unix.SetsockoptInt(txFD, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, txSockbuf); err != nil {
		_ = unix.SetsockoptInt(txFD, unix.SOL_SOCKET, unix.SO_SNDBUF, txSockbuf)
	}
	// Best-effort SO_MARK tagging ("PQET" = 0x50514554) so the eBPF TC Egress Zero-RST
	// Guard immediately passes our own raw packets (including ttl_poison decoys / custom flags).
	// Ignore EPERM gracefully when running with CAP_NET_RAW alone (without CAP_NET_ADMIN).
	txMarked := true
	txMarkErr := unix.SetsockoptInt(txFD, unix.SOL_SOCKET, unix.SO_MARK, int(TunnelSocketMark))
	if txMarkErr != nil {
		txMarked = false
		if errors.Is(txMarkErr, unix.EPERM) || errors.Is(txMarkErr, unix.EACCES) {
			slog.Debug("wire: SO_MARK on TX AF_PACKET skipped (missing CAP_NET_ADMIN)", "iface", ifaceName, "err", txMarkErr)
		} else {
			slog.Warn("wire: best-effort SO_MARK on TX AF_PACKET failed", "iface", ifaceName, "err", txMarkErr)
		}
	}
	if err := unix.Bind(txFD, &unix.SockaddrLinklayer{
		Protocol: 0,
		Ifindex:  ifIndex,
	}); err != nil {
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("wire: bind tx AF_PACKET on %q (ifindex=%d): %w", ifaceName, ifIndex, err)
	}

	// 2. Open RX AF_PACKET socket with TPACKET_V3 mmap ring + Classic BPF filter.
	ethAllBE := htons(unix.ETH_P_ALL)
	rxFD, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(ethAllBE))
	if err != nil {
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("wire: open rx AF_PACKET on %q: %w", ifaceName, err)
	}

	// Attach BPF filter BEFORE binding and setting up RX ring so unwanted traffic never enters userspace.
	fprog := unix.SockFprog{
		Len:    uint16(len(rxProg)),
		Filter: &rxProg[0],
	}
	if err := unix.SetsockoptSockFprog(rxFD, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		_ = unix.Close(rxFD)
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("wire: attach rx BPF filter on %q: %w", ifaceName, err)
	}

	if err := unix.SetsockoptInt(rxFD, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		_ = unix.Close(rxFD)
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("wire: enable TPACKET_V3 on %q: %w", ifaceName, err)
	}

	req3 := unix.TpacketReq3{
		Block_size:     tpacketBlockSize,
		Block_nr:       blockNr,
		Frame_size:     tpacketFrameSize,
		Frame_nr:       (tpacketBlockSize / tpacketFrameSize) * blockNr,
		Retire_blk_tov: tpacketRetireTimeoutMs,
	}
	if err := unix.SetsockoptTpacketReq3(rxFD, unix.SOL_PACKET, unix.PACKET_RX_RING, &req3); err != nil {
		_ = unix.Close(rxFD)
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("wire: configure PACKET_RX_RING (%d bytes) on %q: %w", actualRingBytes, ifaceName, err)
	}

	ring, err := unix.Mmap(rxFD, 0, actualRingBytes, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Close(rxFD)
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("wire: mmap TPACKET_V3 ring (%d bytes) on %q: %w", actualRingBytes, ifaceName, err)
	}

	if err := unix.Bind(rxFD, &unix.SockaddrLinklayer{
		Protocol: ethAllBE,
		Ifindex:  ifIndex,
	}); err != nil {
		_ = unix.Munmap(ring)
		_ = unix.Close(rxFD)
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("wire: bind rx AF_PACKET on %q (ifindex=%d): %w", ifaceName, ifIndex, err)
	}

	// 3. Create non-blocking eventfd so Close() wakes Poll() instantaneously without hanging.
	wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Munmap(ring)
		_ = unix.Close(rxFD)
		_ = unix.Close(txFD)
		return nil, fmt.Errorf("wire: create eventfd: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t := &AFPacketTransport{
		txFD:       txFD,
		rxFD:       rxFD,
		wakeFD:     wakeFD,
		ring:       ring,
		blockSize:  tpacketBlockSize,
		blockNr:    blockNr,
		localIP:    opts.LocalIP.Unmap(),
		localPort:  localPort,
		preferIPv6: opts.PreferIPv6,
		pollMs:     pollMs,
		txMarked:   txMarked,
		txMarkErr:  txMarkErr,
		cancel:     cancel,
		txBufPool: sync.Pool{
			New: func() any {
				b := make([]byte, defaultFrameBufCap)
				return &b
			},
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

// UpdateSnapshot atomically updates the L2/L3 gateway MAC & local IP topology snapshot.
func (t *AFPacketTransport) UpdateSnapshot(snap netdisc.LinkSnapshot) {
	cp := snap.Clone()
	t.snap.Store(&cp)
}

// TxSocketMarked reports whether SO_MARK (TunnelSocketMark) was successfully set
// on the underlying AF_PACKET TX socket.
func (t *AFPacketTransport) TxSocketMarked() bool {
	return t.txMarked
}

// TxMarkError returns the error encountered while applying SO_MARK to the TX socket, if any.
func (t *AFPacketTransport) TxMarkError() error {
	return t.txMarkErr
}

// LocalAddr returns the primary local IP and bound port from the latest LinkSnapshot
// (or the explicit LocalIP override when configured, e.g., for IPv6 /64 rotation).
func (t *AFPacketTransport) LocalAddr() netip.AddrPort {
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

func (t *AFPacketTransport) resolveMACsAndLocal(seg *tcpstate.Segment) (srcMAC, dstMAC net.HardwareAddr, err error) {
	s := t.snap.Load()
	if s == nil {
		return nil, nil, errors.New("wire: missing LinkSnapshot")
	}
	if seg.Remote.Addr().Unmap().Is6() {
		if s.IPv6 == nil {
			return nil, nil, errors.New("wire: IPv6 topology unavailable in LinkSnapshot")
		}
		srcMAC = s.IPv6.LocalMAC
		dstMAC = s.IPv6.GatewayMAC
		if !seg.Local.IsValid() {
			seg.Local = netip.AddrPortFrom(s.IPv6.LocalIP.Unmap(), t.localPort)
		}
	} else {
		if s.IPv4 == nil {
			return nil, nil, errors.New("wire: IPv4 topology unavailable in LinkSnapshot")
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
	return srcMAC, dstMAC, nil
}

// Send serializes seg with zero allocations using EncodeSegmentInto and injects it
// directly via the bound AF_PACKET TX socket.
func (t *AFPacketTransport) Send(seg tcpstate.Segment) error {
	if t.closed.Load() {
		return tcpstate.ErrClosed
	}

	srcMAC, dstMAC, err := t.resolveMACsAndLocal(&seg)
	if err != nil {
		return err
	}

	bp := t.txBufPool.Get().(*[]byte)
	frame, err := EncodeSegmentInto(*bp, srcMAC, dstMAC, seg)
	if err != nil {
		t.txBufPool.Put(bp)
		return err
	}
	if cap(frame) > cap(*bp) {
		*bp = frame[:cap(frame)]
	}

	t.writeMu.Lock()
	if t.closed.Load() || t.txFD < 0 {
		t.writeMu.Unlock()
		t.txBufPool.Put(bp)
		return tcpstate.ErrClosed
	}
	_, writeErr := unix.Write(t.txFD, frame)
	t.writeMu.Unlock()

	t.txBufPool.Put(bp)
	return writeErr
}

// SendBatch encodes and transmits multiple TCP segments in batched sendmmsg(2) syscalls.
func (t *AFPacketTransport) SendBatch(segs []tcpstate.Segment) error {
	if len(segs) == 0 {
		return nil
	}
	if len(segs) == 1 {
		return t.Send(segs[0])
	}
	if t.closed.Load() {
		return tcpstate.ErrClosed
	}

	for offset := 0; offset < len(segs); offset += maxSendBatchSize {
		end := offset + maxSendBatchSize
		if end > len(segs) {
			end = len(segs)
		}
		if err := t.sendBatchChunk(segs[offset:end]); err != nil {
			return err
		}
	}
	return nil
}

func (t *AFPacketTransport) sendBatchChunk(chunk []tcpstate.Segment) error {
	n := len(chunk)
	var (
		bufPtrs [maxSendBatchSize]*[]byte
		iovs    [maxSendBatchSize]unix.Iovec
		msgs    [maxSendBatchSize]mmsghdr
	)

	encoded := 0
	defer func() {
		for i := 0; i < encoded; i++ {
			t.txBufPool.Put(bufPtrs[i])
		}
	}()

	for i := 0; i < n; i++ {
		seg := chunk[i]
		srcMAC, dstMAC, err := t.resolveMACsAndLocal(&seg)
		if err != nil {
			return err
		}
		bp := t.txBufPool.Get().(*[]byte)
		bufPtrs[i] = bp
		encoded++

		frame, err := EncodeSegmentInto(*bp, srcMAC, dstMAC, seg)
		if err != nil {
			return err
		}
		if cap(frame) > cap(*bp) {
			*bp = frame[:cap(frame)]
		}

		iovs[i].Base = &frame[0]
		iovs[i].SetLen(len(frame))
		msgs[i].Hdr.Iov = &iovs[i]
		msgs[i].Hdr.SetIovlen(1)
	}

	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.closed.Load() || t.txFD < 0 {
		return tcpstate.ErrClosed
	}

	sent := 0
	for sent < n {
		r1, _, errno := unix.Syscall6(
			unix.SYS_SENDMMSG,
			uintptr(t.txFD),
			uintptr(unsafe.Pointer(&msgs[sent])),
			uintptr(n-sent),
			0,
			0,
			0,
		)
		if errno != 0 {
			if errno == unix.EINTR {
				continue
			}
			return errno
		}
		if r1 == 0 {
			return errors.New("wire: sendmmsg sent 0 messages")
		}
		sent += int(r1)
	}
	return nil
}

// Recv blocks until the next inbound TCP segment arrives on the TPACKET_V3 mmap ring
// (including zero-payload SYN, SYN-ACK, pure ACK, FIN, and RST segments) or ctx/transport closes.
func (t *AFPacketTransport) Recv(ctx context.Context) (tcpstate.Segment, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()

	for {
		if t.closed.Load() || t.ring == nil {
			return tcpstate.Segment{}, tcpstate.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return tcpstate.Segment{}, err
		}

		// 1. Drain any remaining packets in the currently open TPACKET_V3 block.
		if t.curBlockOpen {
			seg, ok := t.nextFromCurrentBlockLocked()
			if ok {
				return seg, nil
			}
			continue
		}

		// 2. Check if the next TPACKET_V3 block has been handed to userspace by the kernel.
		blkBase := int(t.curBlockIdx) * int(t.blockSize)
		blk := t.ring[blkBase : blkBase+int(t.blockSize)]
		hdr := (*unix.TpacketHdrV1)(unsafe.Pointer(&blk[8]))

		status := atomic.LoadUint32(&hdr.Block_status)
		if status&unix.TP_STATUS_USER != 0 {
			numPkts := hdr.Num_pkts
			if numPkts == 0 {
				// Empty retired block: immediately return to kernel.
				atomic.StoreUint32(&hdr.Block_status, unix.TP_STATUS_KERNEL)
				t.curBlockIdx = (t.curBlockIdx + 1) % t.blockNr
				continue
			}
			t.curBlockOpen = true
			t.curPktIdx = 0
			t.curNumPkts = numPkts
			t.curPktOff = hdr.Offset_to_first_pkt
			seg, ok := t.nextFromCurrentBlockLocked()
			if ok {
				return seg, nil
			}
			continue
		}

		// 3. No ready block yet: sleep in poll(2) waiting on rxFD OR wakeFD (instant Close wakeup).
		pollFds := [2]unix.PollFd{
			{Fd: int32(t.rxFD), Events: unix.POLLIN},
			{Fd: int32(t.wakeFD), Events: unix.POLLIN},
		}
		_, err := unix.Poll(pollFds[:], t.pollMs)
		if err != nil && err != unix.EINTR {
			if t.closed.Load() {
				return tcpstate.Segment{}, tcpstate.ErrClosed
			}
			return tcpstate.Segment{}, err
		}
		if pollFds[1].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP) != 0 || t.closed.Load() {
			return tcpstate.Segment{}, tcpstate.ErrClosed
		}
	}
}

func (t *AFPacketTransport) nextFromCurrentBlockLocked() (tcpstate.Segment, bool) {
	blkBase := int(t.curBlockIdx) * int(t.blockSize)
	blk := t.ring[blkBase : blkBase+int(t.blockSize)]

	for t.curPktIdx < t.curNumPkts {
		off := t.curPktOff
		if off+uint32(unsafe.Sizeof(unix.Tpacket3Hdr{})) > t.blockSize {
			break
		}
		pktHdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&blk[off]))
		t.curPktIdx++
		if pktHdr.Next_offset != 0 {
			t.curPktOff = off + pktHdr.Next_offset
		} else {
			// Last packet in block.
			t.curPktIdx = t.curNumPkts
		}

		frameStart := off + uint32(pktHdr.Mac)
		frameEnd := frameStart + pktHdr.Snaplen
		if frameEnd > t.blockSize || frameEnd <= frameStart {
			continue
		}

		// DecodeSegment copies only the TCP payload into an owned slice so the ring block
		// can be safely recycled back to the kernel immediately.
		seg, err := DecodeSegment(blk[frameStart:frameEnd], nil)
		if err != nil {
			continue
		}
		return seg, true
	}

	// Block completely drained: release back to kernel and advance block ring pointer.
	hdr := (*unix.TpacketHdrV1)(unsafe.Pointer(&blk[8]))
	atomic.StoreUint32(&hdr.Block_status, unix.TP_STATUS_KERNEL)
	t.curBlockOpen = false
	t.curPktIdx = 0
	t.curNumPkts = 0
	t.curPktOff = 0
	t.curBlockIdx = (t.curBlockIdx + 1) % t.blockNr
	return tcpstate.Segment{}, false
}

// Close wakes any blocked Recv immediately via eventfd, unmaps the TPACKET_V3 ring,
// and closes all file descriptors cleanly without hanging.
func (t *AFPacketTransport) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	t.cancel()
	t.wg.Wait()

	// Wake any blocked Poll() in Recv immediately.
	if t.wakeFD >= 0 {
		var one [8]byte
		binary.LittleEndian.PutUint64(one[:], 1)
		_, _ = unix.Write(t.wakeFD, one[:])
	}

	t.writeMu.Lock()
	if t.txFD >= 0 {
		_ = unix.Close(t.txFD)
		t.txFD = -1
	}
	t.writeMu.Unlock()

	t.readMu.Lock()
	if t.ring != nil {
		_ = unix.Munmap(t.ring)
		t.ring = nil
	}
	if t.rxFD >= 0 {
		_ = unix.Close(t.rxFD)
		t.rxFD = -1
	}
	if t.wakeFD >= 0 {
		_ = unix.Close(t.wakeFD)
		t.wakeFD = -1
	}
	t.readMu.Unlock()
	return nil
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | (v>>8)&0x00ff
}

func randomEphemeralPort() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return 32768 + (binary.BigEndian.Uint16(b[:]) % 32768)
}
