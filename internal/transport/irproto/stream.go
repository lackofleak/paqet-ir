package irproto

import (
	"errors"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	defaultStreamRecvWindow = 8 * 1024 * 1024  // 8 MiB (> 7x BDP at 100Mbps/90ms RTT; prevents flow-control stalls under loss)
	defaultConnRecvWindow   = 16 * 1024 * 1024 // 16 MiB connection-wide receive window
	defaultStreamSendBufMax = 2 * 1024 * 1024  // 2 MiB per-stream send buffer
	interactiveByteThresh   = 32 * 1024        // Streams with < 32 KiB in recent 1s window get Tier-1 QoS priority
	interactiveWindowDur    = 1 * time.Second
	maxOOOIntervals         = 16384            // Safety ceiling on non-contiguous fragmented intervals (anti-DoS)
)

var (
	ErrConnClosed   = errors.New("irproto: connection closed")
	ErrStreamClosed = errors.New("irproto: stream closed")
	ErrStreamReset  = errors.New("irproto: stream reset by peer")
)

// byteRing is an O(1) growable circular byte buffer with zero O(N) memmove compaction.
type byteRing struct {
	buf   []byte
	head  int
	count int
}

func (r *byteRing) Len() int { return r.count }

func (r *byteRing) Reset() {
	r.buf = nil
	r.head = 0
	r.count = 0
}

func (r *byteRing) grow(need int) {
	newCap := len(r.buf) * 2
	if newCap < 4096 {
		newCap = 4096
	}
	for newCap < r.count+need {
		newCap *= 2
	}
	nb := make([]byte, newCap)
	if r.count > 0 {
		first := len(r.buf) - r.head
		if first >= r.count {
			copy(nb, r.buf[r.head:r.head+r.count])
		} else {
			copy(nb, r.buf[r.head:])
			copy(nb[first:], r.buf[:r.count-first])
		}
	}
	r.buf = nb
	r.head = 0
}

func (r *byteRing) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	if r.count+len(p) > len(r.buf) {
		r.grow(len(p))
	}
	tail := (r.head + r.count) % len(r.buf)
	first := len(r.buf) - tail
	if first >= len(p) {
		copy(r.buf[tail:], p)
	} else {
		copy(r.buf[tail:], p[:first])
		copy(r.buf[0:], p[first:])
	}
	r.count += len(p)
}

func (r *byteRing) Read(dst []byte) int {
	n := len(dst)
	if n > r.count {
		n = r.count
	}
	if n == 0 {
		return 0
	}
	first := len(r.buf) - r.head
	if first >= n {
		copy(dst, r.buf[r.head:r.head+n])
	} else {
		copy(dst, r.buf[r.head:])
		copy(dst[first:], r.buf[:n-first])
	}
	r.head = (r.head + n) % len(r.buf)
	r.count -= n
	if r.count == 0 {
		r.head = 0
	}
	return n
}

type rxChunk struct {
	offset uint64
	data   []byte
}

// Stream is a full-duplex reliable byte stream multiplexed inside an irproto.Conn,
// natively supporting net.Conn AND TCP-style half-close via CloseWrite() error.
type Stream struct {
	id   uint64
	conn *Conn

	mu sync.Mutex

	// Send side state (O(1) circular ring buffer).
	sendRing    byteRing
	sendBaseOff uint64 // Stream offset of next byte to emit to wire
	writeOff    uint64 // Total bytes accepted by Write() (= sendBaseOff + sendRing.Len())
	sendLimit   uint64 // Peer's advertised MAX_STREAM_DATA
	writeClosed bool
	finEmitted  bool
	resetSent   bool

	// QoS Tier-1 vs Tier-2 tracking.
	recentBytesSent uint64
	recentWinStart  time.Time
	drrDeficit      int

	// Receive side state (out-of-order interval-coalesced reassembly -> O(1) readRing).
	readRing        byteRing
	readOff         uint64 // Next contiguous stream offset to deliver to Read()
	reasmOff        uint64 // Highest contiguous offset assembled into readRing
	rxHighestOffset uint64 // Highest received stream byte offset ever accepted (including OOO)
	rxCredited      uint64 // Highest offset already credited to Conn.connBytesRead
	oooChunks       []rxChunk
	oooBytes        uint64 // Exact total bytes currently buffered across coalesced oooChunks
	finReceived     bool
	finOff          uint64
	recvWindow      uint64
	maxRecvAdvert   uint64
	resetReceived   bool
	rxClosed        bool
	closed          bool

	// Deadlines & wakeups.
	readDeadline  time.Time
	writeDeadline time.Time
	readNotify    chan struct{}
	writeNotify   chan struct{}
	dlNotify      chan struct{}
}

func newStream(conn *Conn, id uint64, recvWin, peerInitWin uint64) *Stream {
	if recvWin == 0 {
		recvWin = defaultStreamRecvWindow
	}
	if peerInitWin == 0 {
		peerInitWin = defaultStreamRecvWindow
	}
	return &Stream{
		id:            id,
		conn:          conn,
		sendLimit:     peerInitWin,
		recvWindow:    recvWin,
		maxRecvAdvert: recvWin,
		readNotify:    make(chan struct{}, 1),
		writeNotify:   make(chan struct{}, 1),
		dlNotify:      make(chan struct{}),
	}
}

func (s *Stream) ID() uint64 { return s.id }

func (s *Stream) signalRead() {
	select {
	case s.readNotify <- struct{}{}:
	default:
	}
}

func (s *Stream) signalWrite() {
	select {
	case s.writeNotify <- struct{}{}:
	default:
	}
}

func (s *Stream) bumpDeadlineLocked() {
	close(s.dlNotify)
	s.dlNotify = make(chan struct{})
}

func (s *Stream) sendBufLenLocked() int {
	return s.sendRing.Len()
}

// isInteractiveLocked classifies the stream into QoS Tier 1 (< 32 KiB sent in recent 1s window
// AND small current backlog < 32 KiB) vs Tier 2 (sustained bulk transfer).
func (s *Stream) isInteractiveLocked(now time.Time) bool {
	if s.sendRing.Len() >= interactiveByteThresh {
		return false
	}
	if s.recentWinStart.IsZero() || now.Sub(s.recentWinStart) >= interactiveWindowDur {
		s.recentWinStart = now
		s.recentBytesSent = 0
		return true
	}
	return s.recentBytesSent < interactiveByteThresh
}

// hasSendableDataLocked reports whether the stream has buffered bytes or a pending FIN to emit.
func (s *Stream) hasSendableDataLocked(connAvail uint64) bool {
	if s.resetSent {
		return false
	}
	if s.sendRing.Len() > 0 && s.sendBaseOff < s.sendLimit && connAvail > 0 {
		return true
	}
	if s.writeClosed && !s.finEmitted && s.sendRing.Len() == 0 {
		return true
	}
	return false
}

// popSendFrameLocked extracts up to maxBytes of queued stream data (and FIN if end reached).
func (s *Stream) popSendFrameLocked(maxBytes int, connAvail uint64, now time.Time) (streamDataFrame, bool) {
	if s.resetSent {
		return streamDataFrame{}, false
	}
	if s.sendRing.Len() == 0 {
		if s.writeClosed && !s.finEmitted {
			s.finEmitted = true
			return streamDataFrame{
				StreamID: s.id,
				Offset:   s.sendBaseOff,
				FIN:      true,
			}, true
		}
		return streamDataFrame{}, false
	}

	if s.sendBaseOff >= s.sendLimit || connAvail == 0 || maxBytes <= 0 {
		return streamDataFrame{}, false
	}

	availStream := s.sendLimit - s.sendBaseOff
	n := uint64(s.sendRing.Len())
	if uint64(maxBytes) < n {
		n = uint64(maxBytes)
	}
	if availStream < n {
		n = availStream
	}
	if connAvail < n {
		n = connAvail
	}
	if n == 0 {
		return streamDataFrame{}, false
	}

	chunk := make([]byte, n)
	s.sendRing.Read(chunk)
	off := s.sendBaseOff
	s.sendBaseOff += n

	fin := false
	if s.sendRing.Len() == 0 && s.writeClosed && !s.finEmitted {
		fin = true
		s.finEmitted = true
	}

	if s.recentWinStart.IsZero() || now.Sub(s.recentWinStart) >= interactiveWindowDur {
		s.recentWinStart = now
		s.recentBytesSent = 0
	}
	s.recentBytesSent += n

	s.signalWrite()
	return streamDataFrame{
		StreamID: s.id,
		Offset:   off,
		FIN:      fin,
		Data:     chunk,
	}, true
}

// onReceiveData inserts an incoming (possibly out-of-order) stream frame into the
// reassembly buffer and wakes blocked Readers.
// Returns (accepted, creditDelta): accepted is true if the frame was accepted (buffered,
// delivered, already duplicate, or stream closed/reset), or false if dropped due to
// receive-window/buffer pressure (in which case the caller MUST NOT ACK the containing packet).
// creditDelta is non-zero when the stream's read side is already closed/reset and newly
// arriving late bytes must be immediately credited to Conn.connBytesRead.
func (s *Stream) onReceiveData(offset uint64, data []byte, fin bool) (bool, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	end := offset + uint64(len(data))
	if s.closed || s.rxClosed || s.resetReceived {
		var creditDelta uint64
		if end > s.rxHighestOffset {
			s.rxHighestOffset = end
		}
		if s.rxHighestOffset > s.rxCredited {
			creditDelta = s.rxHighestOffset - s.rxCredited
			s.rxCredited = s.rxHighestOffset
		}
		return true, creditDelta
	}

	if end <= s.reasmOff {
		if fin {
			s.finReceived = true
			s.finOff = end
			s.signalRead()
		}
		return true, 0
	}

	// Enforce advertised stream receive window strictly before accepting payload or FIN.
	if end > s.maxRecvAdvert {
		return false, 0
	}

	if len(data) > 0 {
		if offset < s.reasmOff {
			skip := s.reasmOff - offset
			data = data[skip:]
			offset = s.reasmOff
		}
		if offset == s.reasmOff {
			s.readRing.Write(data)
			s.reasmOff += uint64(len(data))
			s.drainOOOChunksLocked()
		} else {
			if !s.insertOOOChunkLocked(offset, data) {
				return false, 0
			}
		}
		if end > s.rxHighestOffset {
			s.rxHighestOffset = end
		}
	}

	if fin {
		s.finReceived = true
		s.finOff = end
	}

	s.signalRead()
	return true, 0
}

// insertOOOChunkLocked inserts [offset, offset+len(data)) into s.oooChunks while
// coalescing any immediately adjacent or overlapping intervals so thousands of sequential
// OOO packets behind a single lost packet collapse into 1 contiguous interval.
// Total buffered OOO bytes are bounded by s.recvWindow (the advertised stream receive window).
func (s *Stream) insertOOOChunkLocked(offset uint64, data []byte) bool {
	if len(data) == 0 {
		return true
	}
	start := offset
	end := offset + uint64(len(data))
	if end > s.maxRecvAdvert {
		return false
	}

	// Find the first existing interval that overlaps or touches [start, end): chEnd >= start.
	first := sort.Search(len(s.oooChunks), func(i int) bool {
		return s.oooChunks[i].offset+uint64(len(s.oooChunks[i].data)) >= start
	})

	// Disjoint from all existing intervals: insert a new interval.
	if first == len(s.oooChunks) || s.oooChunks[first].offset > end {
		if len(s.oooChunks) >= maxOOOIntervals {
			return false
		}
		if s.oooBytes+uint64(len(data)) > s.recvWindow {
			return false
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		s.oooChunks = append(s.oooChunks, rxChunk{})
		copy(s.oooChunks[first+1:], s.oooChunks[first:])
		s.oooChunks[first] = rxChunk{offset: start, data: cp}
		s.oooBytes += uint64(len(cp))
		return true
	}

	// Find the last existing interval that overlaps or touches [start, end).
	last := first
	for last+1 < len(s.oooChunks) && s.oooChunks[last+1].offset <= end {
		last++
	}

	firstCh := s.oooChunks[first]
	firstStart := firstCh.offset
	firstEnd := firstStart + uint64(len(firstCh.data))

	// Exact or subset duplicate of an already-buffered interval: accept with zero alloc.
	if first == last && start >= firstStart && end <= firstEnd {
		return true
	}

	// Hot path: right-extension / adjacent append onto a single interval (O(1) amortized).
	if first == last && start >= firstStart && end > firstEnd {
		overlap := firstEnd - start
		add := data[overlap:]
		if s.oooBytes+uint64(len(add)) > s.recvWindow {
			return false
		}
		s.oooChunks[first].data = append(s.oooChunks[first].data, add...)
		s.oooBytes += uint64(len(add))
		return true
	}

	// General merge across intervals [first..last] and [start, end).
	mergedStart := firstStart
	if start < mergedStart {
		mergedStart = start
	}
	lastCh := s.oooChunks[last]
	mergedEnd := lastCh.offset + uint64(len(lastCh.data))
	if end > mergedEnd {
		mergedEnd = end
	}

	var oldBytes uint64
	for i := first; i <= last; i++ {
		oldBytes += uint64(len(s.oooChunks[i].data))
	}
	newLen := mergedEnd - mergedStart
	if s.oooBytes-oldBytes+newLen > s.recvWindow {
		return false
	}

	var merged []byte
	need := int(newLen)
	if mergedStart == firstStart {
		buf := firstCh.data
		if cap(buf) >= need {
			buf = buf[:need]
		} else {
			newCap := cap(buf) * 2
			if newCap < need {
				newCap = need
			}
			nb := make([]byte, need, newCap)
			copy(nb, buf)
			buf = nb
		}
		for i := first + 1; i <= last; i++ {
			ch := s.oooChunks[i]
			copy(buf[ch.offset-mergedStart:], ch.data)
		}
		copy(buf[start-mergedStart:], data)
		merged = buf
	} else {
		buf := make([]byte, need)
		for i := first; i <= last; i++ {
			ch := s.oooChunks[i]
			copy(buf[ch.offset-mergedStart:], ch.data)
		}
		copy(buf[start-mergedStart:], data)
		merged = buf
	}

	s.oooChunks[first] = rxChunk{offset: mergedStart, data: merged}
	if last > first {
		tail := len(s.oooChunks) - (last + 1)
		copy(s.oooChunks[first+1:], s.oooChunks[last+1:])
		for i := first + 1 + tail; i < len(s.oooChunks); i++ {
			s.oooChunks[i] = rxChunk{}
		}
		s.oooChunks = s.oooChunks[:first+1+tail]
	}
	s.oooBytes = s.oooBytes - oldBytes + newLen
	return true
}

func (s *Stream) drainOOOChunksLocked() {
	consumed := 0
	for consumed < len(s.oooChunks) {
		ch := s.oooChunks[consumed]
		chEnd := ch.offset + uint64(len(ch.data))
		if chEnd <= s.reasmOff {
			s.oooBytes -= uint64(len(ch.data))
			consumed++
			continue
		}
		if ch.offset > s.reasmOff {
			break
		}
		skip := s.reasmOff - ch.offset
		s.readRing.Write(ch.data[skip:])
		s.reasmOff += uint64(len(ch.data) - int(skip))
		s.oooBytes -= uint64(len(ch.data))
		consumed++
	}
	if consumed > 0 {
		rem := len(s.oooChunks) - consumed
		copy(s.oooChunks, s.oooChunks[consumed:])
		for i := rem; i < len(s.oooChunks); i++ {
			s.oooChunks[i] = rxChunk{}
		}
		s.oooChunks = s.oooChunks[:rem]
	}
}

func (s *Stream) onPeerMaxStreamData(newLimit uint64) {
	s.mu.Lock()
	if newLimit > s.sendLimit {
		s.sendLimit = newLimit
		s.signalWrite()
	}
	s.mu.Unlock()
}

func (s *Stream) onPeerReset() uint64 {
	s.mu.Lock()
	s.resetReceived = true
	s.rxClosed = true
	s.readRing.Reset()
	s.oooChunks = nil
	s.oooBytes = 0
	var creditDelta uint64
	if s.rxHighestOffset > s.rxCredited {
		creditDelta = s.rxHighestOffset - s.rxCredited
		s.rxCredited = s.rxHighestOffset
	}
	s.signalRead()
	s.signalWrite()
	s.mu.Unlock()
	return creditDelta
}

func (s *Stream) onConnClosed() {
	s.mu.Lock()
	s.signalRead()
	s.signalWrite()
	s.mu.Unlock()
}

// Read implements net.Conn.Read, returning contiguous stream bytes or io.EOF once peer FIN is reached.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for {
		s.mu.Lock()
		if s.readRing.Len() > 0 {
			n := s.readRing.Read(p)
			s.readOff += uint64(n)

			var creditDelta uint64
			if s.readOff > s.rxCredited {
				creditDelta = s.readOff - s.rxCredited
				s.rxCredited = s.readOff
			}

			var sendWinUpdate bool
			var nextAdvert uint64
			if !s.rxClosed && !s.closed && s.readOff+s.recvWindow >= s.maxRecvAdvert+s.recvWindow/4 {
				s.maxRecvAdvert = s.readOff + s.recvWindow
				nextAdvert = s.maxRecvAdvert
				sendWinUpdate = true
			}
			s.mu.Unlock()

			s.conn.onStreamBytesRead(uint64(n), creditDelta, s.id, sendWinUpdate, nextAdvert)
			return n, nil
		}

		if s.finReceived && s.readOff >= s.finOff {
			s.mu.Unlock()
			return 0, io.EOF
		}
		if s.resetReceived {
			s.mu.Unlock()
			return 0, ErrStreamReset
		}
		if s.closed || s.rxClosed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if s.conn.IsClosed() {
			s.mu.Unlock()
			return 0, io.EOF
		}

		dl := s.readDeadline
		dlCh := s.dlNotify
		s.mu.Unlock()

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
		case <-s.readNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
		case <-s.conn.closeCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// Write implements net.Conn.Write, buffering stream bytes and waking the priority TX scheduler.
func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	for written < len(p) {
		s.mu.Lock()
		if s.closed || s.writeClosed || s.resetSent {
			s.mu.Unlock()
			return written, net.ErrClosed
		}
		if s.resetReceived {
			s.mu.Unlock()
			return written, ErrStreamReset
		}
		if s.conn.IsClosed() {
			s.mu.Unlock()
			return written, ErrConnClosed
		}

		space := defaultStreamSendBufMax - s.sendRing.Len()
		if space > 0 {
			take := len(p) - written
			if take > space {
				take = space
			}
			s.sendRing.Write(p[written : written+take])
			s.writeOff += uint64(take)
			written += take
			s.mu.Unlock()

			s.conn.onStreamBytesWritten(uint64(take))
			continue
		}

		dl := s.writeDeadline
		dlCh := s.dlNotify
		s.mu.Unlock()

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
		case <-s.writeNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
		case <-s.conn.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return written, ErrConnClosed
		case <-timerC:
			return written, os.ErrDeadlineExceeded
		}
	}
	return written, nil
}

// CloseWrite performs TCP-style half-close, transmitting a FIN flag on the final stream
// offset while keeping the read side open until the peer also sends FIN.
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	if s.writeClosed || s.closed {
		s.mu.Unlock()
		return nil
	}
	s.writeClosed = true
	s.signalWrite()
	s.mu.Unlock()

	s.conn.wakeTX()
	return nil
}

// CloseRead closes the read side of the stream, immediately crediting any buffered/unread
// bytes back to the connection-level flow-control window and signaling RESET_STREAM if the
// peer has not yet finished sending.
func (s *Stream) CloseRead() error {
	s.mu.Lock()
	if s.rxClosed || s.closed {
		s.mu.Unlock()
		return nil
	}
	needReset := !s.finReceived && !s.resetReceived
	s.rxClosed = true
	s.readRing.Reset()
	s.oooChunks = nil
	s.oooBytes = 0
	var creditDelta uint64
	if s.rxHighestOffset > s.rxCredited {
		creditDelta = s.rxHighestOffset - s.rxCredited
		s.rxCredited = s.rxHighestOffset
	}
	s.signalRead()
	s.mu.Unlock()

	if creditDelta > 0 {
		s.conn.creditConnBytesRead(creditDelta)
	}
	if needReset {
		s.conn.queueStreamReset(s.id)
	}
	return nil
}

// Close closes both directions of the stream, ensuring any already-buffered write bytes
// and FIN are still flushed to the peer before the stream is removed from the TX scheduler.
func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	needReset := !s.finReceived && !s.resetReceived && !s.rxClosed
	s.closed = true
	s.rxClosed = true
	s.writeClosed = true
	s.readRing.Reset()
	s.oooChunks = nil
	s.oooBytes = 0
	var creditDelta uint64
	if s.rxHighestOffset > s.rxCredited {
		creditDelta = s.rxHighestOffset - s.rxCredited
		s.rxCredited = s.rxHighestOffset
	}
	highWater := s.rxHighestOffset
	canRemoveNow := s.sendRing.Len() == 0 && s.finEmitted
	s.signalRead()
	s.signalWrite()
	s.mu.Unlock()

	if canRemoveNow {
		s.conn.removeStreamWithCredit(s.id, creditDelta, highWater, needReset)
	} else {
		if creditDelta > 0 {
			s.conn.creditConnBytesRead(creditDelta)
		}
		if needReset {
			s.conn.queueStreamReset(s.id)
		} else {
			s.conn.wakeTX()
		}
	}
	return nil
}

func (s *Stream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

func (s *Stream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.writeDeadline = t
	s.bumpDeadlineLocked()
	s.mu.Unlock()
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.bumpDeadlineLocked()
	s.mu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	s.bumpDeadlineLocked()
	s.mu.Unlock()
	return nil
}
