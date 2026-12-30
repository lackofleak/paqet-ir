package irproto

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const listenerAcceptQueueLen = 128

// Listener demultiplexes inbound irproto packets from a shared server net.PacketConn
// (typically *wire.StealthPacketConn on Kharej) into per-remote *Conn sessions.
type Listener struct {
	pktConn net.PacketConn
	cfg     Config

	mu        sync.RWMutex
	conns     map[string]*Conn
	bySession map[uint64]*Conn
	acceptCh  chan *Conn

	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
	wg        sync.WaitGroup
}

// Listen starts a server-side irproto.Listener over pktConn.
func Listen(pktConn net.PacketConn, cfg Config) (*Listener, error) {
	if pktConn == nil {
		return nil, errors.New("irproto: nil server PacketConn")
	}
	ln := &Listener{
		pktConn:   pktConn,
		cfg:       cfg,
		conns:     make(map[string]*Conn),
		bySession: make(map[uint64]*Conn),
		acceptCh:  make(chan *Conn, listenerAcceptQueueLen),
		closeCh:   make(chan struct{}),
	}
	ln.wg.Add(1)
	go ln.rxLoop()
	return ln, nil
}

// Accept blocks until a new peer *Conn arrives or the Listener closes.
func (l *Listener) Accept() (*Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closeCh:
		return nil, ErrConnClosed
	}
}

// Addr returns the listener's local network address.
func (l *Listener) Addr() net.Addr {
	return l.pktConn.LocalAddr()
}

// Close stops the listener's RX loop and closes all accepted *Conn sessions.
// It does NOT close pktConn (owned by the caller / ServerRunner).
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.closeCh)
		_ = l.pktConn.SetReadDeadline(time.Now())

		l.mu.Lock()
		seen := make(map[*Conn]struct{}, len(l.conns))
		conns := make([]*Conn, 0, len(l.conns))
		for _, c := range l.conns {
			if _, dup := seen[c]; !dup {
				seen[c] = struct{}{}
				conns = append(conns, c)
			}
		}
		l.conns = make(map[string]*Conn)
		l.bySession = make(map[uint64]*Conn)
		l.mu.Unlock()

		for _, c := range conns {
			_ = c.Close()
		}
		l.wg.Wait()
	})
	return nil
}

func (l *Listener) rxLoop() {
	defer l.wg.Done()
	buf := make([]byte, 65536)
	for {
		if l.closed.Load() {
			return
		}
		n, addr, err := l.pktConn.ReadFrom(buf)
		if err != nil {
			if l.closed.Load() {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if n < basePktHeaderLen || addr == nil {
			continue
		}
		l.dispatch(addr, buf[:n])
	}
}

func (l *Listener) dispatch(addr net.Addr, pkt []byte) {
	key := addr.String()

	// Check if this packet carries an authenticated FramePathAttach handshake.
	_, pf, isPathAttach := extractPathAttachFrame(pkt)
	if isPathAttach {
		// FAIL-CLOSED: Reject any unauthenticated or malformed path-attach attempt with 0 reply bytes!
		if !verifyPathAuthTag(l.cfg.PathAuthSecret, pathAttachDomain, pf.SessionID, pf.PathID, pf.Tag) {
			return
		}
		if pf.PathID > 0 {
			// Secondary subflow attachment: MUST match an existing open authenticated session!
			l.mu.Lock()
			if l.closed.Load() {
				l.mu.Unlock()
				return
			}
			existing := l.bySession[pf.SessionID]
			if existing == nil || existing.IsClosed() {
				l.mu.Unlock()
				return
			}
			l.conns[key] = existing
			l.mu.Unlock()

			existing.registerServerPath(pf.PathID, addr)
			existing.handlePacketOnPath(pkt, pf.PathID, addr)
			return
		}
	}

	l.mu.RLock()
	conn := l.conns[key]
	l.mu.RUnlock()

	if conn != nil && !conn.IsClosed() {
		if isPathAttach && pf.PathID == 0 {
			l.mu.Lock()
			if !l.closed.Load() {
				l.bySession[pf.SessionID] = conn
			}
			l.mu.Unlock()
		}
		conn.handlePacketOnPath(pkt, 0, addr)
		return
	}

	// Do not spawn a fresh session on a trailing ConnClose packet from an already-closed peer.
	hdr, bodyOff, err := decodePacketHeader(pkt)
	if err != nil || hdr.PacketNum == 0 {
		return
	}
	if bodyOff < len(pkt) && pkt[bodyOff] == frameTypeConnClose {
		return
	}

	l.mu.Lock()
	if l.closed.Load() {
		l.mu.Unlock()
		return
	}
	if cur, ok := l.conns[key]; ok && !cur.IsClosed() {
		if isPathAttach && pf.PathID == 0 {
			l.bySession[pf.SessionID] = cur
		}
		l.mu.Unlock()
		cur.handlePacketOnPath(pkt, 0, addr)
		return
	}

	var newC *Conn
	newC = newConn(l.pktConn, addr, true, false, l.cfg, func() {
		l.mu.Lock()
		for k, cur := range l.conns {
			if cur == newC {
				delete(l.conns, k)
			}
		}
		for sid, cur := range l.bySession {
			if cur == newC {
				delete(l.bySession, sid)
			}
		}
		l.mu.Unlock()
	})
	l.conns[key] = newC
	if isPathAttach && pf.PathID == 0 {
		l.bySession[pf.SessionID] = newC
	}
	l.mu.Unlock()

	newC.start()
	newC.handlePacketOnPath(pkt, 0, addr)

	select {
	case l.acceptCh <- newC:
	default:
		_ = newC.Close()
	}
}
