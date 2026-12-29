package tcpstate

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

var (
	ErrClosed = errors.New("tcpstate: connection closed")
	ErrReset  = errors.New("tcpstate: connection reset by peer")
)

const (
	defaultInitialRTO    = 200 * time.Millisecond
	defaultMaxRTO        = 2 * time.Second
	defaultMaxRetransmit = 12
	defaultMaxWindowSegs = 24
	defaultMaxOOOSegs    = 64
	defaultMaxOOOBytes   = 128 * 1024
)

// HandshakeConnOptions tunes reliability timers for HandshakeConn.
type HandshakeConnOptions struct {
	InitialRTO    time.Duration
	MaxRTO        time.Duration
	MaxRetransmit int
	DelayedAck    time.Duration
}

type unackedSeg struct {
	seq         uint32
	endSeq      uint32
	payload     []byte
	psh         bool
	sentAt      time.Time
	rto         time.Duration
	retransmits int
}

// HandshakeConn implements a bounded reliable byte-stream net.Conn over Shadow TCP.
// It is used strictly during:
//  1. The initial TLS 1.3 handshake (uTLS on Iran, crypto/tls.Server on Kharej), and
//  2. Transparent decoy fallback relaying on Kharej for unauthenticated probers.
//
// Once the TLS 1.3 handshake completes, callers invoke MarkReadDone() -> Flush(ctx)
// -> Detach() to atomically hand off the exact TCP sequence/timestamp state to
// zero-HoL Datagram Data Mode without sending FIN.
type HandshakeConn struct {
	tcb    *TCB
	sendFn func(Segment) error
	opts   HandshakeConnOptions

	mu             sync.Mutex
	closed         bool
	detached       bool
	readDone       bool
	peerFIN        bool
	hasFIN         bool
	finSeq         uint32
	err            error
	synPending     bool
	synAckPending  bool
	synSentAt      time.Time
	synRTO         time.Duration
	synRetransmits int

	readBuf  []byte
	ooo      map[uint32][]byte
	oooBytes int
	unacked  []unackedSeg
	leftover []Segment

	readDeadline  time.Time
	writeDeadline time.Time
	deadlineCh    chan struct{}

	readReady  chan struct{}
	ackReady   chan struct{}
	stateReady chan struct{}
	doneCh     chan struct{}
	doneOnce   sync.Once
	wg         sync.WaitGroup
}

// NewHandshakeConn creates a reliable Shadow TCP net.Conn bound to tcb and sendFn.
func NewHandshakeConn(tcb *TCB, sendFn func(Segment) error, opts HandshakeConnOptions) *HandshakeConn {
	if opts.InitialRTO <= 0 {
		opts.InitialRTO = defaultInitialRTO
	}
	if opts.MaxRTO <= 0 {
		opts.MaxRTO = defaultMaxRTO
	}
	if opts.MaxRetransmit <= 0 {
		opts.MaxRetransmit = defaultMaxRetransmit
	}
	if opts.DelayedAck <= 0 {
		opts.DelayedAck = DelayedAckTimeout
	}

	hc := &HandshakeConn{
		tcb:        tcb,
		sendFn:     sendFn,
		opts:       opts,
		ooo:        make(map[uint32][]byte),
		deadlineCh: make(chan struct{}),
		readReady:  make(chan struct{}, 1),
		ackReady:   make(chan struct{}, 1),
		stateReady: make(chan struct{}, 1),
		doneCh:     make(chan struct{}),
	}

	hc.wg.Add(1)
	go hc.timerLoop()
	return hc
}

func (c *HandshakeConn) signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (c *HandshakeConn) stopDone() {
	c.doneOnce.Do(func() {
		close(c.doneCh)
	})
}

func (c *HandshakeConn) timerLoop() {
	defer c.wg.Done()
	tickInterval := c.opts.DelayedAck / 2
	if tickInterval < 5*time.Millisecond {
		tickInterval = 5 * time.Millisecond
	}
	if tickInterval > 25*time.Millisecond {
		tickInterval = 25 * time.Millisecond
	}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.doneCh:
			return
		case now := <-ticker.C:
			c.onTick(now)
		}
	}
}

func (c *HandshakeConn) onTick(now time.Time) {
	var toSend []Segment

	c.mu.Lock()
	if c.closed || c.detached {
		c.mu.Unlock()
		return
	}

	// 1. Retransmit SYN or SYN+ACK if handshake stalled.
	if c.synPending && now.Sub(c.synSentAt) >= c.synRTO {
		if c.synRetransmits >= c.opts.MaxRetransmit {
			c.err = errors.New("tcpstate: SYN retransmit limit exceeded")
			c.closed = true
			c.stopDone()
			c.signal(c.stateReady)
			c.signal(c.readReady)
			c.signal(c.ackReady)
			c.mu.Unlock()
			return
		}
		c.synRetransmits++
		c.synSentAt = now
		c.synRTO = min(c.synRTO*2, c.opts.MaxRTO)
		toSend = append(toSend, c.tcb.RebuildSYN())
	} else if c.synAckPending && now.Sub(c.synSentAt) >= c.synRTO {
		if c.synRetransmits >= c.opts.MaxRetransmit {
			c.err = errors.New("tcpstate: SYN-ACK retransmit limit exceeded")
			c.closed = true
			c.stopDone()
			c.signal(c.stateReady)
			c.signal(c.readReady)
			c.signal(c.ackReady)
			c.mu.Unlock()
			return
		}
		c.synRetransmits++
		c.synSentAt = now
		c.synRTO = min(c.synRTO*2, c.opts.MaxRTO)
		toSend = append(toSend, c.tcb.RebuildSYNACK())
	}

	// 2. Retransmit unacknowledged data segments.
	for i := range c.unacked {
		u := &c.unacked[i]
		if now.Sub(u.sentAt) >= u.rto {
			if u.retransmits >= c.opts.MaxRetransmit {
				c.err = errors.New("tcpstate: data retransmit limit exceeded")
				c.closed = true
				c.stopDone()
				c.signal(c.readReady)
				c.signal(c.ackReady)
				c.mu.Unlock()
				return
			}
			u.retransmits++
			u.sentAt = now
			u.rto = min(u.rto*2, c.opts.MaxRTO)
			toSend = append(toSend, c.tcb.BuildRetransmitSegment(u.seq, u.payload, u.psh))
		}
	}

	// 3. Emit delayed pure ACK if no outbound traffic piggybacked it within 40ms.
	if len(toSend) == 0 && c.tcb.State() == StateEstablished && c.tcb.ShouldDelayedAck(now) {
		toSend = append(toSend, c.tcb.BuildPureACK())
	}
	c.mu.Unlock()

	for _, seg := range toSend {
		_ = c.sendFn(seg)
	}
}

// DialHandshake performs an active Linux 3-way TCP handshake (SYN -> SYN-ACK -> ACK)
// with RTO retransmission until ESTABLISHED or ctx cancellation.
func (c *HandshakeConn) DialHandshake(ctx context.Context) error {
	c.mu.Lock()
	if c.closed || c.detached {
		c.mu.Unlock()
		return ErrClosed
	}
	syn := c.tcb.BuildSYN()
	c.synPending = true
	c.synSentAt = time.Now()
	c.synRTO = c.opts.InitialRTO
	c.synRetransmits = 0
	c.mu.Unlock()

	if err := c.sendFn(syn); err != nil {
		return err
	}

	for {
		c.mu.Lock()
		if c.tcb.State() == StateEstablished {
			c.mu.Unlock()
			return nil
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return err
		}
		if c.closed || c.detached {
			c.mu.Unlock()
			return ErrClosed
		}
		c.mu.Unlock()

		select {
		case <-c.stateReady:
		case <-c.doneCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// AcceptHandshake performs a passive Linux 3-way TCP handshake upon receiving an initial SYN
// (sends SYN-ACK with RTO retransmission until the peer's ACK arrives).
func (c *HandshakeConn) AcceptHandshake(ctx context.Context, syn Segment) error {
	c.mu.Lock()
	if c.closed || c.detached {
		c.mu.Unlock()
		return ErrClosed
	}
	synAck, err := c.tcb.AcceptSYN(syn)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.synAckPending = true
	c.synSentAt = time.Now()
	c.synRTO = c.opts.InitialRTO
	c.synRetransmits = 0
	c.mu.Unlock()

	if err := c.sendFn(synAck); err != nil {
		return err
	}

	for {
		c.mu.Lock()
		if c.tcb.State() == StateEstablished {
			c.mu.Unlock()
			return nil
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return err
		}
		if c.closed || c.detached {
			c.mu.Unlock()
			return ErrClosed
		}
		c.mu.Unlock()

		select {
		case <-c.stateReady:
		case <-c.doneCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Deliver feeds an incoming segment for this 4-tuple into HandshakeConn.
// Returns false if the connection has already been detached into Data Mode.
func (c *HandshakeConn) Deliver(seg Segment) bool {
	var toSend []Segment

	c.mu.Lock()
	if c.detached {
		c.mu.Unlock()
		return false
	}
	if c.closed {
		c.mu.Unlock()
		return true
	}

	c.tcb.UpdatePeerTimestamp(seg)

	if seg.Flags.RST {
		c.err = ErrReset
		c.closed = true
		c.stopDone()
		c.signal(c.stateReady)
		c.signal(c.readReady)
		c.signal(c.ackReady)
		c.mu.Unlock()
		return true
	}

	state := c.tcb.State()

	// Active opener waiting for SYN-ACK.
	if state == StateSynSent {
		if seg.Flags.SYN && seg.Flags.ACK {
			ackSeg, err := c.tcb.HandleSYNACK(seg)
			if err == nil {
				c.synPending = false
				toSend = append(toSend, ackSeg)
				c.signal(c.stateReady)
			}
		}
		c.mu.Unlock()
		for _, s := range toSend {
			_ = c.sendFn(s)
		}
		return true
	}

	// Passive listener waiting for final ACK.
	if state == StateSynReceived {
		if seg.Flags.SYN && !seg.Flags.ACK {
			// Retransmitted SYN: peer probably lost our SYN-ACK.
			toSend = append(toSend, c.tcb.RebuildSYNACK())
			c.mu.Unlock()
			for _, s := range toSend {
				_ = c.sendFn(s)
			}
			return true
		}
		if seg.Flags.ACK {
			if err := c.tcb.HandleHandshakeACK(seg); err == nil {
				c.synAckPending = false
				c.signal(c.stateReady)
				// Fall through to process any payload piggybacked on this ACK.
			} else {
				c.mu.Unlock()
				return true
			}
		} else {
			c.mu.Unlock()
			return true
		}
	}

	// Already ESTABLISHED, FIN_WAIT_1, or CLOSE_WAIT.
	// If peer retransmits SYN-ACK (our final handshake ACK was lost), re-ACK it.
	if seg.Flags.SYN && seg.Flags.ACK {
		toSend = append(toSend, c.tcb.BuildPureACK())
		c.mu.Unlock()
		for _, s := range toSend {
			_ = c.sendFn(s)
		}
		return true
	}

	// Process incoming ACK for our unacked send queue.
	if seg.Flags.ACK && len(c.unacked) > 0 {
		pruned := 0
		for pruned < len(c.unacked) && SeqBeforeOrEqual(c.unacked[pruned].endSeq, seg.Ack) {
			pruned++
		}
		if pruned > 0 {
			c.unacked = append(c.unacked[:0], c.unacked[pruned:]...)
			c.signal(c.ackReady)
		}
	}

	// If caller already finished reading TLS handshake records (e.g. client waiting in Flush)
	// and a Data Mode segment arrives early, preserve it verbatim for Data Mode handoff.
	if c.readDone {
		if len(seg.Payload) > 0 {
			c.leftover = append(c.leftover, seg.Clone())
		}
		c.mu.Unlock()
		return true
	}

	// Process incoming payload bytes in-order.
	if len(seg.Payload) > 0 {
		rcvNxt := c.tcb.RcvNxt()
		segSeq := seg.Seq
		payload := seg.Payload
		segEnd := segSeq + uint32(len(payload))

		if SeqBeforeOrEqual(segEnd, rcvNxt) {
			// Retransmission of already received bytes: send immediate ACK.
			toSend = append(toSend, c.tcb.BuildPureACK())
		} else {
			if SeqBefore(segSeq, rcvNxt) {
				// Partial overlap with already received bytes.
				trim := rcvNxt - segSeq
				payload = payload[trim:]
				segSeq = rcvNxt
			}

			if segSeq == rcvNxt {
				c.readBuf = append(c.readBuf, payload...)
				shouldAck := c.tcb.AdvanceRcvNxtInOrder(uint32(len(payload)))
				drainedOOO := c.drainOOOLocked()
				c.tcb.SetRxQueueBytes(len(c.readBuf) + c.oooBytes)
				c.signal(c.readReady)
				if shouldAck || drainedOOO {
					toSend = append(toSend, c.tcb.BuildPureACK())
				}
			} else if SeqAfter(segSeq, rcvNxt) {
				// Out-of-order segment within bounded window.
				delta := int(int32(segSeq - rcvNxt))
				if delta > 0 && delta < defaultMaxOOOBytes &&
					len(c.ooo) < defaultMaxOOOSegs &&
					c.oooBytes+len(payload) <= defaultMaxOOOBytes {
					if existing, ok := c.ooo[segSeq]; !ok || len(payload) > len(existing) {
						if ok {
							c.oooBytes -= len(existing)
						}
						cp := make([]byte, len(payload))
						copy(cp, payload)
						c.ooo[segSeq] = cp
						c.oooBytes += len(cp)
						c.tcb.SetRxQueueBytes(len(c.readBuf) + c.oooBytes)
					}
				}
				// Send immediate dup-ACK per RFC 5681.
				toSend = append(toSend, c.tcb.BuildPureACK())
			}
		}
	}

	// Process incoming FIN.
	if seg.Flags.FIN {
		c.hasFIN = true
		c.finSeq = seg.Seq + uint32(len(seg.Payload))
	}
	if c.hasFIN && !c.peerFIN && c.tcb.RcvNxt() == c.finSeq {
		c.peerFIN = true
		c.tcb.OnPeerFIN()
		toSend = append(toSend, c.tcb.BuildPureACK())
		c.signal(c.readReady)
	}

	c.mu.Unlock()

	for _, s := range toSend {
		_ = c.sendFn(s)
	}
	return true
}

func (c *HandshakeConn) drainOOOLocked() bool {
	drained := false
	for {
		rcvNxt := c.tcb.RcvNxt()
		progressed := false
		for seq, data := range c.ooo {
			end := seq + uint32(len(data))
			if SeqBeforeOrEqual(end, rcvNxt) {
				c.oooBytes -= len(data)
				delete(c.ooo, seq)
				progressed = true
				continue
			}
			if SeqBeforeOrEqual(seq, rcvNxt) && SeqAfter(end, rcvNxt) {
				trim := rcvNxt - seq
				chunk := data[trim:]
				c.readBuf = append(c.readBuf, chunk...)
				c.tcb.AdvanceRcvNxtInOrder(uint32(len(chunk)))
				c.oooBytes -= len(data)
				delete(c.ooo, seq)
				drained = true
				progressed = true
				break
			}
		}
		if !progressed {
			break
		}
	}
	return drained
}

// Read implements net.Conn.Read, returning in-order reassembled stream bytes.
func (c *HandshakeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if len(c.readBuf) > 0 {
			n := copy(p, c.readBuf)
			c.readBuf = c.readBuf[n:]
			if len(c.readBuf) == 0 {
				c.readBuf = nil
			}
			c.tcb.SetRxQueueBytes(len(c.readBuf) + c.oooBytes)
			c.mu.Unlock()
			return n, nil
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return 0, err
		}
		if c.peerFIN {
			c.mu.Unlock()
			return 0, io.EOF
		}
		if c.closed || c.detached {
			c.mu.Unlock()
			return 0, io.EOF
		}
		dl := c.readDeadline
		dlCh := c.deadlineCh
		c.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case <-c.readReady:
		case <-dlCh:
		case <-c.doneCh:
		case <-timerC:
			if timer != nil {
				timer.Stop()
			}
			return 0, os.ErrDeadlineExceeded
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// Write implements net.Conn.Write, segmenting p to EffectivePayloadMSS and
// queueing each segment for RTO retransmission until acknowledged.
func (c *HandshakeConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	for written < len(p) {
		c.mu.Lock()
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return written, err
		}
		if c.closed || c.detached {
			c.mu.Unlock()
			return written, ErrClosed
		}

		if len(c.unacked) >= defaultMaxWindowSegs {
			dl := c.writeDeadline
			dlCh := c.deadlineCh
			c.mu.Unlock()

			var timer *time.Timer
			var timerC <-chan time.Time
			if !dl.IsZero() {
				wait := time.Until(dl)
				if wait <= 0 {
					return written, os.ErrDeadlineExceeded
				}
				timer = time.NewTimer(wait)
				timerC = timer.C
			}

			select {
			case <-c.ackReady:
			case <-dlCh:
			case <-c.doneCh:
			case <-timerC:
				if timer != nil {
					timer.Stop()
				}
				return written, os.ErrDeadlineExceeded
			}
			if timer != nil {
				timer.Stop()
			}
			continue
		}

		mss := c.tcb.EffectivePayloadMSS()
		rem := len(p) - written
		chunkLen := rem
		if chunkLen > mss {
			chunkLen = mss
		}
		chunk := make([]byte, chunkLen)
		copy(chunk, p[written:written+chunkLen])
		psh := written+chunkLen == len(p)

		seg := c.tcb.BuildDataSegment(chunk, psh)
		c.unacked = append(c.unacked, unackedSeg{
			seq:     seg.Seq,
			endSeq:  seg.Seq + uint32(len(chunk)),
			payload: chunk,
			psh:     psh,
			sentAt:  time.Now(),
			rto:     c.opts.InitialRTO,
		})
		c.mu.Unlock()

		if err := c.sendFn(seg); err != nil {
			return written, err
		}
		written += chunkLen
	}
	return written, nil
}

// MarkReadDone informs HandshakeConn that upper-layer TLS handshake reading is complete
// so any subsequently arriving payload segments are preserved verbatim for Data Mode.
func (c *HandshakeConn) MarkReadDone() {
	c.mu.Lock()
	c.readDone = true
	c.mu.Unlock()
}

// Flush blocks until all previously written handshake bytes have been acknowledged
// by the peer (retransmitting on RTO if lost), or until ctx expires.
func (c *HandshakeConn) Flush(ctx context.Context) error {
	for {
		c.mu.Lock()
		if len(c.unacked) == 0 {
			c.mu.Unlock()
			return nil
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return err
		}
		if c.closed || c.detached {
			c.mu.Unlock()
			return ErrClosed
		}
		c.mu.Unlock()

		select {
		case <-c.ackReady:
		case <-c.doneCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Detach stops HandshakeConn without sending FIN, emits a final pure ACK if
// any received handshake bytes are unacknowledged, and returns the exact TCB
// StateSnapshot plus any early Data Mode segments buffered after MarkReadDone.
func (c *HandshakeConn) Detach() (StateSnapshot, []Segment) {
	var finalAck *Segment
	c.mu.Lock()
	c.detached = true
	if c.tcb.NeedAck() {
		ack := c.tcb.BuildPureACK()
		finalAck = &ack
	}
	snap := c.tcb.Snapshot()
	leftover := c.leftover
	c.leftover = nil
	c.mu.Unlock()

	c.stopDone()
	c.wg.Wait()

	if finalAck != nil {
		_ = c.sendFn(*finalAck)
	}
	return snap, leftover
}

// Snapshot returns the current TCB StateSnapshot without detaching.
func (c *HandshakeConn) Snapshot() StateSnapshot {
	return c.tcb.Snapshot()
}

// Close sends a graceful FIN+ACK (if not already detached/closed) and stops background timers.
func (c *HandshakeConn) Close() error {
	var finSeg *Segment
	c.mu.Lock()
	if !c.closed && !c.detached {
		c.closed = true
		st := c.tcb.State()
		if st == StateEstablished || st == StateCloseWait {
			fin := c.tcb.BuildFIN()
			finSeg = &fin
		}
	}
	c.mu.Unlock()

	c.stopDone()
	c.wg.Wait()

	if finSeg != nil {
		_ = c.sendFn(*finSeg)
	}
	return nil
}

// LocalAddr implements net.Conn.LocalAddr.
func (c *HandshakeConn) LocalAddr() net.Addr {
	return c.tcb.Key().LocalTCPAddr()
}

// RemoteAddr implements net.Conn.RemoteAddr.
func (c *HandshakeConn) RemoteAddr() net.Addr {
	return c.tcb.Key().RemoteTCPAddr()
}

func (c *HandshakeConn) bumpDeadlineLocked() {
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
}

// SetDeadline implements net.Conn.SetDeadline.
func (c *HandshakeConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.bumpDeadlineLocked()
	c.mu.Unlock()
	return nil
}

// SetReadDeadline implements net.Conn.SetReadDeadline.
func (c *HandshakeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.bumpDeadlineLocked()
	c.mu.Unlock()
	return nil
}

// SetWriteDeadline implements net.Conn.SetWriteDeadline.
func (c *HandshakeConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.bumpDeadlineLocked()
	c.mu.Unlock()
	return nil
}
