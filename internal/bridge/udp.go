package bridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/irconfig"
)

const udpNATQueueLen = 128

var udpFrameBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 2+MaxDatagramSize)
		return &buf
	},
}

// WriteDatagram writes a single length-prefixed datagram frame to w using a
// 2-byte big-endian length prefix: [uint16_be(len)][payload].
// Payloads larger than 65535 bytes are rejected with ErrDatagramTooLarge.
func WriteDatagram(w io.Writer, payload []byte) error {
	if len(payload) > MaxDatagramSize {
		return fmt.Errorf("%w: %d > %d", ErrDatagramTooLarge, len(payload), MaxDatagramSize)
	}

	total := 2 + len(payload)
	if total <= 2048 {
		var stackBuf [2048]byte
		binary.BigEndian.PutUint16(stackBuf[:2], uint16(len(payload)))
		copy(stackBuf[2:], payload)
		return writeFull(w, stackBuf[:total])
	}

	bufPtr := udpFrameBufPool.Get().(*[]byte)
	frame := (*bufPtr)[:total]
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)
	err := writeFull(w, frame)
	udpFrameBufPool.Put(bufPtr)
	return err
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// ReadDatagram reads the next non-empty length-prefixed datagram frame from r
// into buf using the 2-byte big-endian length prefix: [uint16_be(len)][payload].
// Zero-length frames (len == 0) are treated as keepalive/no-op frames and skipped.
// If a frame's length exceeds len(buf), its payload is drained to preserve
// stream framing and io.ErrShortBuffer is returned.
func ReadDatagram(r io.Reader, buf []byte) (int, error) {
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n == 0 {
			// Keepalive / no-op frame: ignore and continue reading.
			continue
		}
		if n > len(buf) {
			if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
				return 0, err
			}
			return 0, fmt.Errorf("%w: frame length %d exceeds buffer size %d", io.ErrShortBuffer, n, len(buf))
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return 0, err
		}
		return n, nil
	}
}

type udpNATEntry struct {
	key        netip.AddrPort
	remoteAddr net.Addr
	sendCh     chan []byte
	lastActive atomic.Int64
	done       chan struct{}
	closeOnce  sync.Once

	mu     sync.Mutex
	stream net.Conn
	dgram  DatagramConn
	closed bool
}

func (e *udpNATEntry) touch() {
	e.lastActive.Store(time.Now().UnixNano())
}

type udpForwarder struct {
	bridge *Bridge
	ctx    context.Context
	fwd    irconfig.ForwardConfig
	pc     net.PacketConn

	mu     sync.RWMutex
	closed bool
	nat    map[netip.AddrPort]*udpNATEntry

	wg sync.WaitGroup
}

func newUDPForwarder(b *Bridge, ctx context.Context, fwd irconfig.ForwardConfig, pc net.PacketConn) *udpForwarder {
	return &udpForwarder{
		bridge: b,
		ctx:    ctx,
		fwd:    fwd,
		pc:     pc,
		nat:    make(map[netip.AddrPort]*udpNATEntry),
	}
}

func (b *Bridge) serveUDP(u *udpForwarder) {
	defer b.wg.Done()
	defer func() {
		u.closeAllEntries()
		u.wg.Wait()
	}()

	u.wg.Add(1)
	go u.reapIdleLoop()

	buf := make([]byte, MaxDatagramSize+1)
	for {
		n, remoteAddr, err := u.pc.ReadFrom(buf)
		if err != nil {
			if u.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-u.ctx.Done():
				return
			case <-time.After(5 * time.Millisecond):
				continue
			}
		}

		if n <= 0 || n > MaxDatagramSize {
			continue
		}

		key, ok := canonicalAddrPort(remoteAddr)
		if !ok {
			continue
		}

		entry := u.getOrCreateEntry(key, remoteAddr)
		if entry == nil {
			// Forwarder is shutting down.
			return
		}

		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case entry.sendCh <- pkt:
		default:
			// Drop on backpressure rather than stalling other UDP clients.
		}
	}
}

func canonicalAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if ua, ok := addr.(*net.UDPAddr); ok {
		ap := ua.AddrPort()
		if !ap.IsValid() {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func (u *udpForwarder) getOrCreateEntry(key netip.AddrPort, remoteAddr net.Addr) *udpNATEntry {
	u.mu.RLock()
	if u.closed {
		u.mu.RUnlock()
		return nil
	}
	if entry, ok := u.nat[key]; ok {
		entry.touch()
		u.mu.RUnlock()
		return entry
	}
	u.mu.RUnlock()

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil
	}
	if entry, ok := u.nat[key]; ok {
		entry.touch()
		u.mu.Unlock()
		return entry
	}

	entry := &udpNATEntry{
		key:        key,
		remoteAddr: remoteAddr,
		sendCh:     make(chan []byte, udpNATQueueLen),
		done:       make(chan struct{}),
	}
	entry.touch()
	u.nat[key] = entry
	u.bridge.activeConns.Add(1)
	u.wg.Add(1)
	u.mu.Unlock()

	go u.runEntry(entry)
	return entry
}

func (u *udpForwarder) runEntry(entry *udpNATEntry) {
	defer u.wg.Done()
	defer u.removeAndCloseEntry(entry)

	// Prefer unreliable UDP datagram bypass when supported by the opener/peer,
	// falling back transparently to reliable stream-mode UDP when unsupported.
	if dOpener, ok := u.bridge.opener.(DatagramOpener); ok {
		openCtx, cancel := context.WithTimeout(u.ctx, u.bridge.opts.OpenStreamTimeout)
		dconn, err := dOpener.OpenDatagramFlow(openCtx, u.fwd.Target)
		cancel()
		if err == nil {
			u.runDatagramEntry(entry, dconn)
			return
		}
		if !errors.Is(err, ErrDatagramUnsupported) {
			return
		}
	}

	openCtx, cancel := context.WithTimeout(u.ctx, u.bridge.opts.OpenStreamTimeout)
	stream, err := u.bridge.opener.OpenStream(openCtx, irconfig.ProtoUDP, u.fwd.Target)
	cancel()
	if err != nil {
		return
	}

	entry.mu.Lock()
	if entry.closed {
		entry.mu.Unlock()
		_ = stream.Close()
		return
	}
	entry.stream = stream
	entry.mu.Unlock()
	entry.touch()

	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		defer u.removeAndCloseEntry(entry)
		u.readStreamToUDP(entry, stream)
	}()

	for {
		select {
		case <-u.ctx.Done():
			u.removeAndCloseEntry(entry)
			readerWG.Wait()
			return
		case <-entry.done:
			u.removeAndCloseEntry(entry)
			readerWG.Wait()
			return
		case pkt := <-entry.sendCh:
			entry.touch()
			if err := WriteDatagram(stream, pkt); err != nil {
				u.removeAndCloseEntry(entry)
				readerWG.Wait()
				return
			}
		}
	}
}

func (u *udpForwarder) runDatagramEntry(entry *udpNATEntry, dconn DatagramConn) {
	entry.mu.Lock()
	if entry.closed {
		entry.mu.Unlock()
		_ = dconn.Close()
		return
	}
	entry.dgram = dconn
	entry.mu.Unlock()
	entry.touch()

	rxCtx, rxCancel := context.WithCancel(u.ctx)
	defer rxCancel()

	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		defer u.removeAndCloseEntry(entry)
		for {
			pkt, err := dconn.RecvDatagram(rxCtx)
			if err != nil {
				return
			}
			entry.touch()
			if len(pkt) == 0 {
				continue
			}
			if _, err := u.pc.WriteTo(pkt, entry.remoteAddr); err != nil {
				if u.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
			}
		}
	}()

	for {
		select {
		case <-u.ctx.Done():
			rxCancel()
			u.removeAndCloseEntry(entry)
			readerWG.Wait()
			return
		case <-entry.done:
			rxCancel()
			u.removeAndCloseEntry(entry)
			readerWG.Wait()
			return
		case pkt := <-entry.sendCh:
			entry.touch()
			if err := dconn.SendDatagram(pkt); err != nil {
				rxCancel()
				u.removeAndCloseEntry(entry)
				readerWG.Wait()
				return
			}
		}
	}
}

func (u *udpForwarder) readStreamToUDP(entry *udpNATEntry, stream net.Conn) {
	bufPtr := udpFrameBufPool.Get().(*[]byte)
	defer udpFrameBufPool.Put(bufPtr)
	readBuf := (*bufPtr)[:MaxDatagramSize]

	for {
		n, err := ReadDatagram(stream, readBuf)
		if err != nil {
			return
		}
		entry.touch()
		if _, err := u.pc.WriteTo(readBuf[:n], entry.remoteAddr); err != nil {
			if u.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
		}
	}
}

func (u *udpForwarder) removeAndCloseEntry(entry *udpNATEntry) {
	entry.closeOnce.Do(func() {
		entry.mu.Lock()
		entry.closed = true
		stream := entry.stream
		entry.stream = nil
		dgram := entry.dgram
		entry.dgram = nil
		entry.mu.Unlock()

		close(entry.done)
		if stream != nil {
			_ = stream.Close()
		}
		if dgram != nil {
			_ = dgram.Close()
		}

		u.mu.Lock()
		if cur, ok := u.nat[entry.key]; ok && cur == entry {
			delete(u.nat, entry.key)
		}
		u.mu.Unlock()

		u.bridge.activeConns.Add(-1)
	})
}

func (u *udpForwarder) closeAllEntries() {
	u.mu.Lock()
	u.closed = true
	entries := make([]*udpNATEntry, 0, len(u.nat))
	for _, entry := range u.nat {
		entries = append(entries, entry)
	}
	u.mu.Unlock()

	for _, entry := range entries {
		u.removeAndCloseEntry(entry)
	}
}

func (u *udpForwarder) reapIdleLoop() {
	defer u.wg.Done()

	timeout := u.bridge.opts.UDPIdleTimeout
	interval := timeout / 4
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-u.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-timeout).UnixNano()
			var expired []*udpNATEntry

			u.mu.RLock()
			for _, entry := range u.nat {
				if entry.lastActive.Load() <= cutoff {
					expired = append(expired, entry)
				}
			}
			u.mu.RUnlock()

			for _, entry := range expired {
				u.removeAndCloseEntry(entry)
			}
		}
	}
}
