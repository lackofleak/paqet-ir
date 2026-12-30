package irproto

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/irconfig"
)

const (
	defaultMaxPacketSize = 1320
	minPacketSize        = 256
	ackDelayMax          = 4 * time.Millisecond
	rxBitsetWords      = 8 // 8 * 64 = 512 packet SACK history
	rxWireLossWindow   = 48
	acceptQueueLen     = 256
	maxRetransQueueLen   = 4096
)

// Config configures an irproto.Conn or irproto.Listener.
type Config struct {
	Profile          string  // "eco", "balanced", "gaming", "throughput", "rescue", "custom"
	MaxPacketSize    int     // Initial max irproto packet size in bytes (synced with PLPMTUD/MTU)
	PacingEnabled    bool    // Enable smooth BBR per-packet pacing (default true)
	MaxRateMbps      float64 // Optional max pacing ceiling in Mbps (0 => 1000 Mbps)
	MinSurvivalMbps  float64 // Emergency Brutal Minimum Survival Floor in Mbps
	InitialRateMbps  float64 // Optional initial pacing rate in Mbps
	DisableFEC       bool    // Force Adaptive FEC off (default false = adaptive)
	StreamRecvWin    uint64  // Per-stream receive window (default 4 MiB)
	ConnRecvWin      uint64  // Connection-wide receive window (default 8 MiB)
	MultipathMode    string  // "off" (default), "auto", "stripe", "redundant"
	PathAuthSecret   []byte  // Session secret / PSK for HMAC-SHA256 FramePathAttach/FramePathAck
	SessionID        uint64  // Optional 64-bit multipath session ID (auto-generated on client if 0)
	CoalesceMaxBatch int     // Max ready bulk packets coalesced per WriteBatchTo burst (default 3)
	Now              func() time.Time
}

// ConnStats exposes live irproto transport telemetry for PoolStats, ServerStats, and GET /status.
type ConnStats struct {
	BtlBwMbps         float64
	PacingRateMbps    float64
	SRTTMs            float64
	MinRTTMs          float64
	LossRate          float64
	FECRatio          float64
	FECDataShards     int
	FECParityShards   int
	RetransmitRate    float64
	TxPackets         uint64
	RetransmitPackets uint64
	FECRecovered      uint64
	AppBytesTx        uint64
	AppBytesRx        uint64
	ActiveStreams     int
	MaxPacketSize     int
	ActivePaths       int
	PathStats         []PathStats
}

type retransKind uint8

const (
	retransStreamData retransKind = iota
	retransMaxData
	retransMaxStreamData
	retransStreamReset
)

type retransItem struct {
	kind       retransKind
	streamData streamDataFrame
	streamID   uint64
	val        uint64
	tier1      bool
}

type sentPacket struct {
	pktNum             uint32
	pathID             uint8
	pathSeq            uint32
	sentAt             time.Time
	wireBytes          int
	ackEliciting       bool
	delivAtSend        uint64
	delivTimeAtSend    time.Time
	firstSentAt        time.Time
	isAppLimited       bool
	hasDup             bool
	dupPathID          uint8
	dupPathSeq         uint32
	dupDelivAtSend     uint64
	dupDelivTimeAtSend time.Time
	dupFirstSentAt     time.Time
	dupAppLimited      bool
	fecProtected       bool
	fecK               int
	fecM               int
	frames             []retransItem
}

type txOut struct {
	pkt        []byte
	pktConn    net.PacketConn
	remoteAddr net.Addr
	pathID     uint8
	isBulk     bool

	hasDup        bool
	dupPkt        []byte
	dupPktConn    net.PacketConn
	dupRemoteAddr net.Addr
	dupPathID     uint8
}

type pendingStreamWin struct {
	streamID uint64
	maxData  uint64
}

// Conn is a native event-driven, multiplexed, BBR-paced, Adaptive-FEC transport session
// running directly over a net.PacketConn (typically *wire.StealthPacketConn).
type Conn struct {
	pktConn    net.PacketConn
	remoteAddr net.Addr
	isServer   bool
	ownRxLoop  bool
	cfg        Config
	nowFn      func() time.Time
	onClose    func()

	mu sync.Mutex

	// Packet & stream numbering.
	nextPktNum   uint32
	nextStreamID uint64
	maxPktSize   int

	// Stream table & QoS scheduling state.
	streams           map[uint64]*Stream
	closedStreams     map[uint64]uint64 // sid -> highest credited receive offset
	closedStreamOrder []uint64          // FIFO eviction order for bounded closedStreams
	acceptCh          chan *Stream
	drrOrder          []uint64
	tier1RRIdx        int

	// Connection-level flow control.
	connSendLimit     uint64
	connBytesSent     uint64
	connRecvWindow    uint64
	connBytesRead     uint64
	connMaxRecvAdvert uint64
	streamRecvWindow  uint64

	// Control & retransmit queues.
	pendingMaxData      bool
	pendingMaxDataVal   uint64
	pendingStreamWins   []pendingStreamWin
	pendingResets       []uint64
	pendingParity       []fecParityFrame
	retransTier1        []retransItem
	retransTier2        []retransItem
	connCloseQueued     bool
	connCloseSent       bool

	// Sent packet tracker (unambiguous PacketNum -> sentPacket).
	sentByNum          map[uint32]*sentPacket
	sentOrder          []*sentPacket
	bytesInFlight      int
	largestAcked       uint32
	hasLargestAcked    bool
	lastAckElicitingAt time.Time
	unackedSince       time.Time
	ptoCount           uint32

	// Receiver SACK & OOO-proof pre-FEC raw wire loss state.
	rxHasPkt            bool
	rxLargestPkt        uint32
	rxLargestAt         time.Time
	rxBitset            [rxBitsetWords]uint64
	rxWireBitset        [rxBitsetWords]uint64 // Pre-FEC wire arrivals only (excludes FEC-recovered)
	ackPending          bool
	ackImmediate        bool
	ackDeadline         time.Time
	ackElicitingSince   int
	rxWireEvalNext      uint32
	rxWireLossEWMA      float64
	rxWireLossInit      bool

	// Congestion control & Adaptive FEC.
	cc      *bbrController
	fecCtrl *fecController
	fecTX   fecTXGroup
	fecRX   *fecDecoder

	// Active-Active Multi-Path subflows (paths[0] is always the primary path sharing c.cc).
	paths           [MaxPaths]*pathState
	sessionID       uint64
	path0Registered bool
	lastRxPathID    uint8
	autoRedundant   bool
	pendingPathAcks []pathAuthFrame

	// Telemetry counters.
	txPackets    atomic.Uint64
	retransPkts  atomic.Uint64
	fecRecovered atomic.Uint64
	appBytesTx   atomic.Uint64
	appBytesRx   atomic.Uint64
	lastRxNs     atomic.Int64

	txWakeCh  chan struct{}
	closeCh   chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// Dial creates a client-side irproto.Conn over pktConn talking to remoteAddr.
// Dial launches the event-driven txLoop and rxLoop; zero packets are emitted while idle.
func Dial(pktConn net.PacketConn, remoteAddr net.Addr, cfg Config) (*Conn, error) {
	if pktConn == nil {
		return nil, errors.New("irproto: nil PacketConn")
	}
	if remoteAddr == nil {
		return nil, errors.New("irproto: nil remoteAddr")
	}
	c := newConn(pktConn, remoteAddr, false, true, cfg, nil)
	c.start()
	return c, nil
}

func newConn(pktConn net.PacketConn, remoteAddr net.Addr, isServer, ownRxLoop bool, cfg Config, onClose func()) *Conn {
	if cfg.MaxPacketSize < minPacketSize {
		cfg.MaxPacketSize = defaultMaxPacketSize
	}
	if cfg.StreamRecvWin == 0 {
		cfg.StreamRecvWin = defaultStreamRecvWindow
	}
	if cfg.ConnRecvWin == 0 {
		cfg.ConnRecvWin = defaultConnRecvWindow
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	if cfg.CoalesceMaxBatch <= 0 {
		cfg.CoalesceMaxBatch = irconfig.DefaultCoalesceMaxSegments
	}
	if cfg.CoalesceMaxBatch > 4 {
		cfg.CoalesceMaxBatch = 4
	}
	if len(cfg.PathAuthSecret) > 0 {
		sec := make([]byte, len(cfg.PathAuthSecret))
		copy(sec, cfg.PathAuthSecret)
		cfg.PathAuthSecret = sec
	}

	firstStreamID := uint64(1) // Client uses odd stream IDs: 1, 3, 5...
	if isServer {
		firstStreamID = 2 // Server uses even stream IDs: 2, 4, 6...
	}

	// Path 0 starts as the sole active path (active_paths == 1), so do not cap its
	// initial pacing rate to defaultMultipathInitRateMbps; secondary paths still use
	// the conservative multipath initial rate when attached.
	primaryCfg := cfg
	primaryCfg.MultipathMode = irconfig.MultipathModeOff
	primaryCC := newBBRController(primaryCfg)
	sessID := cfg.SessionID
	if !isServer && sessID == 0 && len(cfg.PathAuthSecret) > 0 {
		sessID = generateSessionID()
	}

	c := &Conn{
		pktConn:           pktConn,
		remoteAddr:        remoteAddr,
		isServer:          isServer,
		ownRxLoop:         ownRxLoop,
		cfg:               cfg,
		nowFn:             nowFn,
		onClose:           onClose,
		nextPktNum:        1,
		nextStreamID:      firstStreamID,
		maxPktSize:        cfg.MaxPacketSize,
		streams:           make(map[uint64]*Stream),
		closedStreams:     make(map[uint64]uint64),
		acceptCh:          make(chan *Stream, acceptQueueLen),
		connSendLimit:     cfg.ConnRecvWin,
		connRecvWindow:    cfg.ConnRecvWin,
		connMaxRecvAdvert: cfg.ConnRecvWin,
		streamRecvWindow:  cfg.StreamRecvWin,
		sentByNum:         make(map[uint32]*sentPacket, 256),
		sentOrder:         make([]*sentPacket, 0, 256),
		cc:                primaryCC,
		fecCtrl:           newFECController(cfg.Profile, cfg.DisableFEC),
		fecRX:             newFECDecoder(),
		sessionID:         sessID,
		txWakeCh:          make(chan struct{}, 1),
		closeCh:           make(chan struct{}),
	}
	c.paths[0] = newPathState(0, inferAddrFamily(remoteAddr), pktConn, remoteAddr, ownRxLoop, primaryCC, true)
	return c
}

func (c *Conn) start() {
	c.wg.Add(1)
	go c.txLoop()
	if c.ownRxLoop {
		c.wg.Add(1)
		go c.rxLoop()
	}
}

func (c *Conn) LocalAddr() net.Addr  { return c.pktConn.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *Conn) IsClosed() bool       { return c.closed.Load() }

// LastRxAt returns the timestamp of the most recent inbound irproto packet.
func (c *Conn) LastRxAt() time.Time {
	ns := c.lastRxNs.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// SetMaxPacketSize dynamically adjusts the maximum irproto packet size in response to
// RFC 8899 PLPMTUD MTU step-up or blackhole snap-back without stalling active streams.
func (c *Conn) SetMaxPacketSize(mtu int) {
	if mtu < minPacketSize {
		return
	}
	c.mu.Lock()
	old := c.maxPktSize
	c.maxPktSize = mtu
	if mtu < old {
		// Reset in-flight FEC group so parity packet never exceeds the smaller MTU.
		c.fecTX.Reset()
	}
	c.mu.Unlock()
	c.wakeTX()
}

// OpenStream opens a new multiplexed bidirectional stream (half-close capable).
// Zero packets are sent until data or CloseWrite is written to the stream.
func (c *Conn) OpenStream() (*Stream, error) {
	if c.closed.Load() {
		return nil, ErrConnClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return nil, ErrConnClosed
	}
	id := c.nextStreamID
	c.nextStreamID += 2
	st := newStream(c, id, c.streamRecvWindow, c.streamRecvWindow)
	c.streams[id] = st
	c.drrOrder = append(c.drrOrder, id)
	return st, nil
}

// AcceptStream blocks until the peer opens a new stream or the connection closes.
func (c *Conn) AcceptStream() (*Stream, error) {
	select {
	case st := <-c.acceptCh:
		return st, nil
	case <-c.closeCh:
		return nil, ErrConnClosed
	}
}

// AcceptStreamContext blocks until a peer stream arrives, ctx cancels, or conn closes.
func (c *Conn) AcceptStreamContext(ctx context.Context) (*Stream, error) {
	select {
	case st := <-c.acceptCh:
		return st, nil
	case <-c.closeCh:
		return nil, ErrConnClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Stats returns a point-in-time snapshot of live congestion, RTT, loss, FEC, path, and stream telemetry.
func (c *Conn) Stats() ConnStats {
	c.mu.Lock()
	activePaths := c.activePathCountLocked()
	pStats := c.pathStatsLocked()
	var (
		btlBw    float64
		paceRate float64
		srttMs   float64
		minRTTMs float64
	)
	if activePaths <= 1 {
		btlBw = c.cc.BtlBwMbps()
		paceRate = bpsToMbps(c.cc.pacingRate)
		srttMs = float64(c.cc.srtt.Microseconds()) / 1000.0
		minRTTMs = float64(c.cc.minRTT.Microseconds()) / 1000.0
	} else {
		srttSum := 0.0
		srttCnt := 0
		for _, ps := range pStats {
			if !ps.Active || ps.Degraded {
				continue
			}
			btlBw += ps.BtlBwMbps
			if ps.SRTTMs > 0 {
				srttSum += ps.SRTTMs
				srttCnt++
			}
			if ps.MinRTTMs > 0 && (minRTTMs == 0 || ps.MinRTTMs < minRTTMs) {
				minRTTMs = ps.MinRTTMs
			}
		}
		for i := 0; i < MaxPaths; i++ {
			if p := c.paths[i]; p != nil && p.active && !p.degraded && p.cc != nil {
				paceRate += bpsToMbps(p.cc.pacingRate)
			}
		}
		if srttCnt > 0 {
			srttMs = srttSum / float64(srttCnt)
		}
	}
	lossRate := c.fecCtrl.LossRate()
	fecRatio := c.fecCtrl.Ratio()
	k, m := c.fecCtrl.Params()
	activeStreams := len(c.streams)
	maxPkt := c.maxPktSize
	c.mu.Unlock()

	txPkts := c.txPackets.Load()
	rePkts := c.retransPkts.Load()
	var retransRate float64
	if txPkts > 0 {
		retransRate = float64(rePkts) / float64(txPkts)
	}

	return ConnStats{
		BtlBwMbps:         btlBw,
		PacingRateMbps:    paceRate,
		SRTTMs:            srttMs,
		MinRTTMs:          minRTTMs,
		LossRate:          lossRate,
		FECRatio:          fecRatio,
		FECDataShards:     k,
		FECParityShards:   m,
		RetransmitRate:    retransRate,
		TxPackets:         txPkts,
		RetransmitPackets: rePkts,
		FECRecovered:      c.fecRecovered.Load(),
		AppBytesTx:        c.appBytesTx.Load(),
		AppBytesRx:        c.appBytesRx.Load(),
		ActiveStreams:     activeStreams,
		MaxPacketSize:     maxPkt,
		ActivePaths:       activePaths,
		PathStats:         pStats,
	}
}

// Close gracefully notifies the peer with FrameConnClose (if open), stops loops,
// and unblocks all streams cleanly.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		// Emit a single best-effort FrameConnClose if we haven't already.
		var closePkt []byte
		if !c.connCloseSent && c.pktConn != nil {
			c.connCloseSent = true
			pktNum := c.nextPktNum
			c.nextPktNum++
			closePkt = encodePacketHeader(make([]byte, 0, 16), packetHeader{
				PacketNum: pktNum,
			})
			closePkt = appendConnCloseFrame(closePkt, 0)
		}
		streams := make([]*Stream, 0, len(c.streams))
		for _, st := range c.streams {
			streams = append(streams, st)
		}
		var secPktConns []net.PacketConn
		for i := 1; i < MaxPaths; i++ {
			if p := c.paths[i]; p != nil && p.ownRxLoop && p.pktConn != nil {
				secPktConns = append(secPktConns, p.pktConn)
			}
		}
		c.mu.Unlock()

		if len(closePkt) > 0 {
			_, _ = c.pktConn.WriteTo(closePkt, c.remoteAddr)
		}

		c.closed.Store(true)
		close(c.closeCh)

		for _, st := range streams {
			st.onConnClosed()
		}

		now := time.Now()
		if c.ownRxLoop {
			_ = c.pktConn.SetReadDeadline(now)
		}
		for _, pc := range secPktConns {
			_ = pc.SetReadDeadline(now)
		}
		c.wg.Wait()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return nil
}

func (c *Conn) wakeTX() {
	select {
	case c.txWakeCh <- struct{}{}:
	default:
	}
}

func (c *Conn) onStreamBytesWritten(n uint64) {
	c.appBytesTx.Add(n)
	c.wakeTX()
}

func (c *Conn) creditConnBytesReadLocked(delta uint64) bool {
	if delta == 0 {
		return false
	}
	c.connBytesRead += delta
	if c.connBytesRead+c.connRecvWindow >= c.connMaxRecvAdvert+c.connRecvWindow/4 {
		c.connMaxRecvAdvert = c.connBytesRead + c.connRecvWindow
		c.pendingMaxData = true
		c.pendingMaxDataVal = c.connMaxRecvAdvert
		return true
	}
	return false
}

func (c *Conn) creditConnBytesRead(delta uint64) {
	if delta == 0 {
		return
	}
	c.mu.Lock()
	wake := c.creditConnBytesReadLocked(delta)
	c.mu.Unlock()
	if wake {
		c.wakeTX()
	}
}

func (c *Conn) onStreamBytesRead(appBytes, creditDelta uint64, streamID uint64, sendStreamWin bool, newStreamMax uint64) {
	c.appBytesRx.Add(appBytes)
	c.mu.Lock()
	wake := false
	if sendStreamWin {
		c.pendingStreamWins = append(c.pendingStreamWins, pendingStreamWin{streamID: streamID, maxData: newStreamMax})
		wake = true
	}
	if c.creditConnBytesReadLocked(creditDelta) {
		wake = true
	}
	c.mu.Unlock()
	if wake {
		c.wakeTX()
	}
}

func (c *Conn) queueStreamReset(streamID uint64) {
	c.mu.Lock()
	c.pendingResets = append(c.pendingResets, streamID)
	c.mu.Unlock()
	c.wakeTX()
}

func (c *Conn) recordClosedStreamLocked(sid uint64, highWater uint64) {
	if prev, exists := c.closedStreams[sid]; exists {
		if highWater > prev {
			c.closedStreams[sid] = highWater
		}
		return
	}
	c.closedStreams[sid] = highWater
	c.closedStreamOrder = append(c.closedStreamOrder, sid)
	if len(c.closedStreams) > 4096 {
		evict := len(c.closedStreamOrder) / 2
		for _, oldSID := range c.closedStreamOrder[:evict] {
			delete(c.closedStreams, oldSID)
		}
		c.closedStreamOrder = append(c.closedStreamOrder[:0], c.closedStreamOrder[evict:]...)
	}
}

func (c *Conn) removeStreamLocked(sid uint64) bool {
	var creditDelta uint64
	var highWater uint64
	if st := c.streams[sid]; st != nil {
		st.mu.Lock()
		st.rxClosed = true
		if st.rxHighestOffset > st.rxCredited {
			creditDelta = st.rxHighestOffset - st.rxCredited
			st.rxCredited = st.rxHighestOffset
		}
		highWater = st.rxHighestOffset
		st.mu.Unlock()
	}
	delete(c.streams, sid)
	c.recordClosedStreamLocked(sid, highWater)
	for i, id := range c.drrOrder {
		if id == sid {
			c.drrOrder = append(c.drrOrder[:i], c.drrOrder[i+1:]...)
			break
		}
	}
	return c.creditConnBytesReadLocked(creditDelta)
}

func (c *Conn) removeStreamWithCredit(sid, creditDelta, highWater uint64, needReset bool) {
	c.mu.Lock()
	wake := c.creditConnBytesReadLocked(creditDelta)
	if c.removeStreamLocked(sid) {
		wake = true
	}
	c.recordClosedStreamLocked(sid, highWater)
	if needReset {
		c.pendingResets = append(c.pendingResets, sid)
		wake = true
	}
	c.mu.Unlock()
	if wake {
		c.wakeTX()
	}
}

func (c *Conn) rxLoop() {
	defer c.wg.Done()
	buf := make([]byte, 65536)
	for {
		if c.closed.Load() {
			return
		}
		n, _, err := c.pktConn.ReadFrom(buf)
		if err != nil {
			if c.closed.Load() {
				return
			}
			// Ignore transient deadline errors unless closed.
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Underlying PacketConn closed permanently.
			go c.Close()
			return
		}
		if n > 0 {
			c.handlePacket(buf[:n])
		}
	}
}

// handlePacket processes one inbound irproto packet on the primary path.
func (c *Conn) handlePacket(raw []byte) {
	c.handlePacketOnPath(raw, 0, c.remoteAddr)
}

// handlePacketOnPath processes one inbound irproto packet arriving on pathID / remoteAddr.
func (c *Conn) handlePacketOnPath(raw []byte, pathID uint8, remoteAddr net.Addr) {
	if c.closed.Load() || len(raw) < basePktHeaderLen {
		return
	}

	hdr, bodyOff, err := decodePacketHeader(raw)
	if err != nil || hdr.PacketNum == 0 {
		return
	}
	body := raw[bodyOff:]
	now := c.nowFn()
	c.lastRxNs.Store(now.UnixNano())

	type lossNotify struct {
		p    *pathState
		loss float64
	}
	var lossNotifies []lossNotify

	c.mu.Lock()
	// Resolve receiving path state & auto-recover if previously marked degraded.
	rxPathID := pathID
	if c.isServer && remoteAddr != nil {
		rxPathID = c.lookupPathByRemoteLocked(remoteAddr)
	}
	if rxPathID < MaxPaths {
		if rp := c.paths[rxPathID]; rp != nil {
			rp.lastRx = now
			if rp.degraded && !rp.degradedByLoss {
				rp.degraded = false
				rp.lossEWMA = 0
				rp.lossInit = false
				rp.winAcked = 0
				rp.winLost = 0
			}
			if rp.active {
				c.lastRxPathID = rxPathID
			}
		}
	}

	// 1. Check duplicate in SACK receive bitset BEFORE mutating it; drop exact duplicates idempotently
	// (naturally deduplicating redundant multi-path transmissions in O(1)!).
	if c.isDuplicatePktLocked(hdr.PacketNum, true) {
		if hdr.AckEliciting {
			c.ackPending = true
			c.ackImmediate = true
		}
		c.mu.Unlock()
		if hdr.AckEliciting {
			c.wakeTX()
		}
		return
	}

	// 2. Process frames inside this packet body FIRST (Strict Drop-Before-ACK Invariant):
	// NEVER record this packet in the ACK/SACK bitset if any FrameStreamData inside it was
	// dropped due to receive-window or buffer pressure, so sender SACK/PTO cleanly retransmits!
	shouldWake, peerClosed, moreRec, ackProcessed, allAccepted := c.processFramesLocked(body, now)

	var recovered []recoveredPacket
	if allAccepted {
		// 3. Record accepted packet in SACK receive bitset & evaluate pre-FEC wire loss window.
		_, isOOO := c.recordReceivedPktLocked(hdr.PacketNum, now, true)
		c.evaluateWireLossLocked()

		if hdr.AckEliciting {
			c.ackPending = true
			c.ackElicitingSince++
			// Immediate ACK on every 2nd packet, out-of-order gap, or small interactive packet.
			if c.ackElicitingSince >= 2 || isOOO || len(raw) <= 300 {
				c.ackImmediate = true
			} else if c.ackDeadline.IsZero() {
				c.ackDeadline = now.Add(ackDelayMax)
			}
		}

		// 4. Feed FEC data shard if tagged (may immediately recover a previously lost sibling packet!).
		if hdr.HasFEC {
			recovered = c.fecRX.AddDataShard(hdr.FECGroupID, hdr.FECShard, hdr.FECData, hdr.FECParity, hdr.PacketNum, body)
		}
	}
	if len(moreRec) > 0 {
		recovered = append(recovered, moreRec...)
	}

	// 5. Process any FEC-recovered packets in 0 extra RTT (also enforcing Drop-Before-ACK!).
	for _, rp := range recovered {
		if c.isDuplicatePktLocked(rp.PacketNum, false) {
			continue
		}
		w2, pc2, _, ap2, acc2 := c.processFramesLocked(rp.Body, now)
		if w2 {
			shouldWake = true
		}
		if pc2 {
			peerClosed = true
		}
		if ap2 {
			ackProcessed = true
		}
		if acc2 {
			c.fecRecovered.Add(1)
			c.recordReceivedPktLocked(rp.PacketNum, now, false)
			// Mark ACK pending so sender learns immediately that rp.PacketNum was recovered (no retransmit!).
			c.ackPending = true
			c.ackImmediate = true
		}
	}

	if ackProcessed {
		fecLoss := c.fecCtrl.LossRate()
		hasGlobalSample := c.fecCtrl.hasSample
		for i := 0; i < MaxPaths; i++ {
			if p := c.paths[i]; p != nil && p.active {
				// Never unlock burst coalescing until at least one full global pre-FEC wire-loss
				// window (48 pkts) has completed, preventing startup loss amplification on lossy links!
				if !hasGlobalSample {
					continue
				}
				pl := p.effectiveLossRate()
				if fecLoss > pl {
					pl = fecLoss
				}
				lossNotifies = append(lossNotifies, lossNotify{p: p, loss: pl})
			}
		}
	}

	if c.ackPending || len(c.pendingPathAcks) > 0 {
		shouldWake = true
	}
	c.mu.Unlock()

	for _, ln := range lossNotifies {
		c.notifyPathLossRate(ln.p, ln.loss)
	}

	if peerClosed {
		go c.Close()
		return
	}
	if shouldWake {
		c.wakeTX()
	}
}

// evaluateWireLossLocked computes exact, OOO-proof, duplicate-proof pre-FEC wire loss
// from rxWireBitset after a reorder margin has passed so multi-path jitter never injects fake loss.
func (c *Conn) evaluateWireLossLocked() {
	if !c.rxHasPkt {
		return
	}
	if c.rxWireEvalNext == 0 {
		c.rxWireEvalNext = c.rxLargestPkt
		return
	}
	// Allow sufficient reorder margin inside the 512-packet rxWireBitset so cross-path
	// queue skew (up to 35-50ms at 56+ Mbps = ~200 pkts) never registers as fake wire loss!
	reorderMargin := uint32(32)
	if c.isMultiPathLocked() {
		reorderMargin = 256
	}
	const maxHistory uint32 = rxBitsetWords*64 - 1

	// If a huge jump occurred beyond the 512-packet history, advance cleanly.
	if c.rxLargestPkt > c.rxWireEvalNext+maxHistory {
		c.rxWireEvalNext = c.rxLargestPkt - maxHistory + reorderMargin
	}

	for c.rxLargestPkt >= c.rxWireEvalNext+rxWireLossWindow+reorderMargin {
		received := uint32(0)
		for pkt := c.rxWireEvalNext; pkt < c.rxWireEvalNext+rxWireLossWindow; pkt++ {
			diff := c.rxLargestPkt - pkt
			if diff < rxBitsetWords*64 {
				if (c.rxWireBitset[diff/64] & (uint64(1) << (diff % 64))) != 0 {
					received++
				}
			}
		}
		lost := uint32(rxWireLossWindow) - received
		sample := float64(lost) / float64(rxWireLossWindow)
		if !c.rxWireLossInit {
			c.rxWireLossEWMA = sample
			c.rxWireLossInit = true
		} else {
			c.rxWireLossEWMA = 0.80*c.rxWireLossEWMA + 0.20*sample
		}
		c.rxWireEvalNext += rxWireLossWindow
	}
}

func (c *Conn) isDuplicatePktLocked(pktNum uint32, fromWire bool) bool {
	if !c.rxHasPkt || pktNum > c.rxLargestPkt {
		return false
	}
	diff := c.rxLargestPkt - pktNum
	if diff >= rxBitsetWords*64 {
		// Very old packet outside 512-packet SACK history: treat as duplicate.
		return true
	}
	word := diff / 64
	mask := uint64(1) << (diff % 64)
	if c.rxBitset[word]&mask != 0 {
		if fromWire {
			c.rxWireBitset[word] |= mask
		}
		return true
	}
	return false
}

func (c *Conn) recordReceivedPktLocked(pktNum uint32, now time.Time, fromWire bool) (isDup bool, isOOO bool) {
	if !c.rxHasPkt {
		c.rxHasPkt = true
		c.rxLargestPkt = pktNum
		c.rxLargestAt = now
		c.rxBitset[0] = 1 // bit 0 = largest
		if fromWire {
			c.rxWireBitset[0] = 1
		}
		return false, false
	}

	if pktNum > c.rxLargestPkt {
		shift := pktNum - c.rxLargestPkt
		isOOO = shift > 1
		shiftBitset(&c.rxBitset, int(shift))
		shiftBitset(&c.rxWireBitset, int(shift))
		c.rxBitset[0] |= 1
		if fromWire {
			c.rxWireBitset[0] |= 1
		}
		c.rxLargestPkt = pktNum
		c.rxLargestAt = now
		return false, isOOO
	}

	diff := c.rxLargestPkt - pktNum
	if diff >= rxBitsetWords*64 {
		// Very old packet outside 512-packet SACK history: treat as duplicate.
		return true, false
	}
	word := diff / 64
	bit := diff % 64
	mask := uint64(1) << bit
	if fromWire {
		c.rxWireBitset[word] |= mask
	}
	if c.rxBitset[word]&mask != 0 {
		return true, false
	}
	c.rxBitset[word] |= mask
	return false, true
}

func shiftBitset(bs *[rxBitsetWords]uint64, shift int) {
	totalBits := rxBitsetWords * 64
	if shift >= totalBits {
		clear(bs[:])
		return
	}
	wordShift := shift / 64
	bitShift := uint(shift % 64)
	for i := rxBitsetWords - 1; i >= 0; i-- {
		var v uint64
		src := i - wordShift
		if src >= 0 {
			v = bs[src] << bitShift
			if bitShift > 0 && src-1 >= 0 {
				v |= bs[src-1] >> (64 - bitShift)
			}
		}
		bs[i] = v
	}
}

func (c *Conn) buildAckFrameLocked(now time.Time) ackFrame {
	var delayUs uint64
	if !c.rxLargestAt.IsZero() && now.After(c.rxLargestAt) {
		delayUs = uint64(now.Sub(c.rxLargestAt).Microseconds())
	}

	// Bitmap bit i (0..63) represents packet (rxLargestPkt - 1 - i), which is bit (i+1) in rxBitset!
	bitmap := (c.rxBitset[0] >> 1) | ((c.rxBitset[1] & 1) << 63)

	var extraBitmaps []uint64
	var extra []ackGapRange
	if c.isMultiPathLocked() && c.rxLargestPkt > 65 {
		// In Active-Active multi-path mode, cross-path RTT/queue skew creates interleaved
		// checkerboard arrivals beyond 64 packets that exhaust gap-run SACK encodings.
		// Emit an exact lossless bitmap covering up to all 512 packets in rxBitset!
		var words [rxBitsetWords - 1]uint64
		lastNonZero := -1
		for k := 0; k < rxBitsetWords-1; k++ {
			if uint32(65+k*64) >= c.rxLargestPkt {
				break
			}
			w := c.rxBitset[k+1] >> 1
			if k+2 < rxBitsetWords {
				w |= (c.rxBitset[k+2] & 1) << 63
			}
			words[k] = w
			if w != 0 {
				lastNonZero = k
			}
		}
		if lastNonZero >= 0 {
			extraBitmaps = words[:lastNonZero+1]
		}
	} else {
		// Encode up to 8 extra SACK ranges beyond the 64-packet bitmap (covering up to 512 packets).
		inRun := false
		gap := uint64(0)
		runLen := uint64(0)
		for d := 65; d < rxBitsetWords*64 && len(extra) < 8; d++ {
			if uint32(d) >= c.rxLargestPkt {
				break
			}
			set := (c.rxBitset[d/64] & (1 << uint(d%64))) != 0
			if set {
				if !inRun {
					inRun = true
					runLen = 1
				} else {
					runLen++
				}
			} else {
				if inRun {
					extra = append(extra, ackGapRange{Gap: gap, Len: runLen})
					inRun = false
					gap = 1
					runLen = 0
				} else {
					gap++
				}
			}
		}
		if inRun && len(extra) < 8 {
			extra = append(extra, ackGapRange{Gap: gap, Len: runLen})
		}
	}

	lossPm := uint16(c.rxWireLossEWMA * 1000.0)
	if lossPm > 1000 {
		lossPm = 1000
	}

	return ackFrame{
		LargestAcked:   c.rxLargestPkt,
		AckDelayUs:     delayUs,
		RxLossPermille: lossPm,
		Bitmap:         bitmap,
		ExtraBitmaps:   extraBitmaps,
		ExtraRanges:    extra,
	}
}

func (c *Conn) processFramesLocked(body []byte, now time.Time) (shouldWake bool, peerClosed bool, recovered []recoveredPacket, ackProcessed bool, allAccepted bool) {
	allAccepted = true
	off := 0
	for off < len(body) {
		ft := body[off]
		off++

		switch {
		case ft&frameTypeStreamMask == frameTypeStreamBase:
			fin := ft&frameStreamFlagFIN != 0
			hasLen := ft&frameStreamFlagHasLen != 0

			sid, n1, ok1 := readVarint(body[off:])
			if !ok1 {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n1

			streamOff, n2, ok2 := readVarint(body[off:])
			if !ok2 {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n2

			var data []byte
			if hasLen {
				dlen, n3, ok3 := readVarint(body[off:])
				if !ok3 || off+n3+int(dlen) > len(body) {
					return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
				}
				off += n3
				data = body[off : off+int(dlen)]
				off += int(dlen)
			} else {
				data = body[off:]
				off = len(body)
			}

			st, acceptDropped := c.getOrAcceptStreamLocked(sid)
			if acceptDropped {
				allAccepted = false
			} else if st != nil {
				accepted, creditDelta := st.onReceiveData(streamOff, data, fin)
				if !accepted {
					allAccepted = false
				} else {
					if creditDelta > 0 && c.creditConnBytesReadLocked(creditDelta) {
						shouldWake = true
					}
					if fin {
						c.ackImmediate = true
					}
				}
			} else if sid != 0 && len(data) > 0 {
				highWater := c.closedStreams[sid]
				end := streamOff + uint64(len(data))
				if end > highWater {
					if c.creditConnBytesReadLocked(end - highWater) {
						shouldWake = true
					}
					c.recordClosedStreamLocked(sid, end)
				}
			}

		case ft == frameTypeAck:
			af, n, ok := decodeAckFrame(body[off:])
			if !ok {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n
			ackProcessed = true
			if c.onAckFrameLocked(af, now) {
				shouldWake = true
			}

		case ft == frameTypeMaxData:
			v, n, ok := readVarint(body[off:])
			if !ok {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n
			if v > c.connSendLimit {
				c.connSendLimit = v
				shouldWake = true
			}

		case ft == frameTypeMaxStreamData:
			sid, n1, ok1 := readVarint(body[off:])
			if !ok1 {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n1
			v, n2, ok2 := readVarint(body[off:])
			if !ok2 {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n2
			if st := c.streams[sid]; st != nil {
				st.onPeerMaxStreamData(v)
				shouldWake = true
			}

		case ft == frameTypeStreamReset:
			sid, n1, ok1 := readVarint(body[off:])
			if !ok1 {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n1
			_, n2, ok2 := readVarint(body[off:])
			if !ok2 {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n2
			if st := c.streams[sid]; st != nil {
				if creditDelta := st.onPeerReset(); creditDelta > 0 && c.creditConnBytesReadLocked(creditDelta) {
					shouldWake = true
				}
			}

		case ft == frameTypeFECParity:
			if off+5 > len(body) {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			pf := fecParityFrame{
				GroupID:   binary.BigEndian.Uint16(body[off : off+2]),
				ParityIdx: body[off+2],
				DataK:     body[off+3],
				ParityM:   body[off+4],
				Payload:   body[off+5:],
			}
			off = len(body) // Parity frame consumes rest of packet.
			if rec := c.fecRX.AddParityShard(pf); len(rec) > 0 {
				recovered = append(recovered, rec...)
			}

		case ft == frameTypeConnClose:
			_, n, ok := readVarint(body[off:])
			if ok {
				off += n
			}
			peerClosed = true
			return shouldWake, peerClosed, recovered, ackProcessed, allAccepted

		case ft == frameTypePing:
			// Zero-byte ACK-eliciting ping; ACK already scheduled by header flag.

		case ft == frameTypePathAttach:
			pf, n, ok := decodePathAuthFrame(body[off:])
			if !ok {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n
			// Fail-closed HMAC-SHA256 verification.
			if c.isServer && verifyPathAuthTag(c.cfg.PathAuthSecret, pathAttachDomain, pf.SessionID, pf.PathID, pf.Tag) {
				if pf.PathID == 0 {
					c.sessionID = pf.SessionID
					c.path0Registered = true
				}
				if pf.PathID < MaxPaths && c.paths[pf.PathID] != nil {
					ackTag := computePathAuthTag(c.cfg.PathAuthSecret, pathAckDomain, pf.SessionID, pf.PathID)
					c.pendingPathAcks = append(c.pendingPathAcks, pathAuthFrame{
						PathID:    pf.PathID,
						SessionID: pf.SessionID,
						Tag:       ackTag,
					})
					shouldWake = true
				}
			}

		case ft == frameTypePathAck:
			pf, n, ok := decodePathAuthFrame(body[off:])
			if !ok {
				return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
			}
			off += n
			if !c.isServer && pf.SessionID == c.sessionID &&
				verifyPathAuthTag(c.cfg.PathAuthSecret, pathAckDomain, pf.SessionID, pf.PathID, pf.Tag) {
				if pf.PathID == 0 {
					c.path0Registered = true
					if c.paths[0] != nil {
						c.paths[0].markAcked()
					}
				} else if pf.PathID < MaxPaths && c.paths[pf.PathID] != nil {
					c.paths[pf.PathID].active = true
					c.paths[pf.PathID].degraded = false
					c.paths[pf.PathID].degradedByLoss = false
					c.paths[pf.PathID].markAcked()
					shouldWake = true
				}
			}

		default:
			// Unknown frame type: stop parsing this packet safely.
			return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
		}
	}
	return shouldWake, peerClosed, recovered, ackProcessed, allAccepted
}

func (c *Conn) getOrAcceptStreamLocked(sid uint64) (*Stream, bool) {
	if st, ok := c.streams[sid]; ok {
		return st, false
	}
	if _, wasClosed := c.closedStreams[sid]; wasClosed {
		return nil, false
	}
	// Peer-initiated stream: client opens odd IDs, server opens even IDs.
	isPeerInitiated := (c.isServer && sid%2 == 1) || (!c.isServer && sid%2 == 0)
	if !isPeerInitiated || sid == 0 {
		return nil, false
	}
	st := newStream(c, sid, c.streamRecvWindow, c.streamRecvWindow)
	select {
	case c.acceptCh <- st:
	default:
		// Accept queue full: reject before ACK so peer retransmits when capacity frees.
		return nil, true
	}
	c.streams[sid] = st
	c.drrOrder = append(c.drrOrder, sid)
	return st, false
}

func ackFrameContains(a ackFrame, pktNum uint32) bool {
	if pktNum > a.LargestAcked {
		return false
	}
	if pktNum == a.LargestAcked {
		return true
	}
	diff := a.LargestAcked - pktNum
	if diff <= 64 {
		return (a.Bitmap & (1 << uint(diff-1))) != 0
	}
	if len(a.ExtraBitmaps) > 0 {
		idx := int((diff - 65) / 64)
		if idx < len(a.ExtraBitmaps) {
			return (a.ExtraBitmaps[idx] & (1 << uint((diff-65)%64))) != 0
		}
		return false
	}
	// Check extra SACK ranges beyond the 64-packet bitmap.
	cursor := uint64(65)
	for _, r := range a.ExtraRanges {
		start := cursor + r.Gap
		end := start + r.Len
		if uint64(diff) >= start && uint64(diff) < end {
			return true
		}
		cursor = end
		if uint64(diff) < start {
			break
		}
	}
	return false
}

// onAckFrameLocked processes an incoming FrameAck: samples unambiguous per-path RTT,
// updates per-path BBR delivery-rate & Adaptive FEC, and runs path-isolated surgical SACK loss detection.
func (c *Conn) onAckFrameLocked(af ackFrame, now time.Time) bool {
	if af.LargestAcked == 0 {
		return false
	}

	if !c.hasLargestAcked || af.LargestAcked > c.largestAcked {
		c.largestAcked = af.LargestAcked
		c.hasLargestAcked = true
	}

	// 1. Unambiguous RTT sample from LargestAcked if still in sentByNum.
	var rttSampledPath [MaxPaths]bool
	if pkt, ok := c.sentByNum[af.LargestAcked]; ok {
		rawRTT := now.Sub(pkt.sentAt)
		ackDelay := time.Duration(af.AckDelayUs) * time.Microsecond
		if pkt.pathID < MaxPaths && c.paths[pkt.pathID] != nil {
			c.paths[pkt.pathID].cc.OnRTTSample(now, rawRTT, ackDelay)
			rttSampledPath[pkt.pathID] = true
		}
		if pkt.hasDup && pkt.dupPathID < MaxPaths && c.paths[pkt.dupPathID] != nil {
			c.paths[pkt.dupPathID].cc.OnRTTSample(now, rawRTT, ackDelay)
			rttSampledPath[pkt.dupPathID] = true
		}
	}

	// 2. Acknowledge newly-acked packets & collect per-path BBR delivery samples.
	type pathDeliverySample struct {
		newlyDelivered        uint64
		sampleSentAt          time.Time
		sampleFirstSentAt     time.Time
		sampleDelivAtSend     uint64
		sampleDelivTimeAtSend time.Time
		sampleAppLimited      bool
		sampleAdvancedLargest bool
		sampleHighestPathSeq  uint32
		sampleHighestSentAt   time.Time
	}
	var perPath [MaxPaths]pathDeliverySample
	newlyAckedCount := 0

	kept := c.sentOrder[:0]
	for _, p := range c.sentOrder {
		if ackFrameContains(af, p.pktNum) {
			delete(c.sentByNum, p.pktNum)
			c.bytesInFlight -= p.wireBytes
			if c.bytesInFlight < 0 {
				c.bytesInFlight = 0
			}
			newlyAckedCount++

			if p.pathID < MaxPaths {
				if ps := c.paths[p.pathID]; ps != nil {
					ps.bytesInFlight -= p.wireBytes
					if ps.bytesInFlight < 0 {
						ps.bytesInFlight = 0
					}
					s := &perPath[p.pathID]
					if !ps.hasLargestAcked || p.pathSeq > ps.largestAckedPathSeq {
						ps.largestAckedPathSeq = p.pathSeq
						ps.hasLargestAcked = true
						s.sampleAdvancedLargest = true
						if p.pathSeq >= s.sampleHighestPathSeq {
							s.sampleHighestPathSeq = p.pathSeq
							s.sampleHighestSentAt = p.sentAt
						}
					}
					ps.lastAckAt = now
					if !p.hasDup {
						ps.observeOutcome(true)
						if ps.degraded && !ps.degradedByLoss {
							ps.degraded = false
							ps.lossEWMA = 0
							ps.lossInit = false
							ps.winAcked = 0
							ps.winLost = 0
						} else {
							c.updatePathLossDegradationLocked(ps, now)
						}
					}
					s.newlyDelivered += uint64(p.wireBytes)
					if p.sentAt.After(s.sampleSentAt) {
						s.sampleSentAt = p.sentAt
						s.sampleFirstSentAt = p.firstSentAt
						s.sampleDelivAtSend = p.delivAtSend
						s.sampleDelivTimeAtSend = p.delivTimeAtSend
						s.sampleAppLimited = p.isAppLimited
					}
				}
			}

			if p.hasDup && p.dupPathID < MaxPaths {
				if ps2 := c.paths[p.dupPathID]; ps2 != nil {
					ps2.bytesInFlight -= p.wireBytes
					if ps2.bytesInFlight < 0 {
						ps2.bytesInFlight = 0
					}
					s2 := &perPath[p.dupPathID]
					if !ps2.hasLargestAcked || p.dupPathSeq > ps2.largestAckedPathSeq {
						ps2.largestAckedPathSeq = p.dupPathSeq
						ps2.hasLargestAcked = true
						s2.sampleAdvancedLargest = true
						if p.dupPathSeq >= s2.sampleHighestPathSeq {
							s2.sampleHighestPathSeq = p.dupPathSeq
							s2.sampleHighestSentAt = p.sentAt
						}
					}
					ps2.lastAckAt = now
					s2.newlyDelivered += uint64(p.wireBytes)
					if p.sentAt.After(s2.sampleSentAt) {
						s2.sampleSentAt = p.sentAt
						s2.sampleFirstSentAt = p.dupFirstSentAt
						s2.sampleDelivAtSend = p.dupDelivAtSend
						s2.sampleDelivTimeAtSend = p.dupDelivTimeAtSend
						s2.sampleAppLimited = p.dupAppLimited
					}
				}
			}
			continue
		}
		kept = append(kept, p)
	}
	c.sentOrder = kept

	// 2b. Per-path RTT refresh: when another path owns global LargestAcked, still update
	// RTT for any path that advanced its own largestAckedPathSeq so its BBR queueInflated
	// state never goes stale!
	for pid := 0; pid < MaxPaths; pid++ {
		if rttSampledPath[pid] {
			continue
		}
		s := &perPath[pid]
		if s.sampleAdvancedLargest && !s.sampleHighestSentAt.IsZero() && c.paths[pid] != nil {
			c.paths[pid].cc.OnRTTSample(now, now.Sub(s.sampleHighestSentAt), 0)
		}
	}

	if newlyAckedCount > 0 {
		c.ptoCount = 0
		if c.hasAckElicitingInFlightLocked() {
			c.unackedSince = now
		} else {
			c.unackedSince = time.Time{}
		}
	}

	// 3. Path-isolated surgical SACK loss detection (RFC 9002 + FEC parity grace window).
	// Comparing per-path pathSeq against path.largestAckedPathSeq prevents false loss
	// declarations caused by RTT differences across multiple active paths!
	lostCount := 0
	kept2 := c.sentOrder[:0]
	for _, p := range c.sentOrder {
		pktThresh := uint32(3)
		if p.fecProtected && p.fecK > 0 {
			pktThresh = uint32(p.fecK + 2)
		}

		isLost := false
		if !p.hasDup {
			pa := c.paths[p.pathID]
			if pa != nil && pa.hasLargestAcked && p.pathSeq < pa.largestAckedPathSeq {
				timeThresh := pa.cc.LossTimeThreshold(p.fecProtected)
				lostByPkt := (pa.largestAckedPathSeq - p.pathSeq) >= pktThresh
				lostByTime := now.Sub(p.sentAt) >= timeThresh
				if lostByPkt || lostByTime {
					isLost = true
				}
			}
		} else {
			pa := c.paths[p.pathID]
			pb := c.paths[p.dupPathID]
			pastA := pa != nil && pa.hasLargestAcked && p.pathSeq < pa.largestAckedPathSeq
			pastB := pb != nil && pb.hasLargestAcked && p.dupPathSeq < pb.largestAckedPathSeq
			if pastA && pastB {
				lostByPkt := (pa.largestAckedPathSeq-p.pathSeq) >= pktThresh && (pb.largestAckedPathSeq-p.dupPathSeq) >= pktThresh
				lostByTime := now.Sub(p.sentAt) >= pa.cc.LossTimeThreshold(p.fecProtected) && now.Sub(p.sentAt) >= pb.cc.LossTimeThreshold(p.fecProtected)
				if lostByPkt || lostByTime {
					isLost = true
				}
			}
		}

		if isLost {
			delete(c.sentByNum, p.pktNum)
			c.bytesInFlight -= p.wireBytes
			if c.bytesInFlight < 0 {
				c.bytesInFlight = 0
			}
			if pa := c.paths[p.pathID]; pa != nil {
				pa.bytesInFlight -= p.wireBytes
				if pa.bytesInFlight < 0 {
					pa.bytesInFlight = 0
				}
				pa.observeOutcome(false)
				c.updatePathLossDegradationLocked(pa, now)
			}
			if p.hasDup {
				if pb := c.paths[p.dupPathID]; pb != nil {
					pb.bytesInFlight -= p.wireBytes
					if pb.bytesInFlight < 0 {
						pb.bytesInFlight = 0
					}
					pb.observeOutcome(false)
					c.updatePathLossDegradationLocked(pb, now)
				}
			}
			if len(p.frames) > 0 {
				c.requeueLostFramesLocked(p.frames)
				c.retransPkts.Add(1)
				lostCount++
			}
			continue
		}
		kept2 = append(kept2, p)
	}
	c.sentOrder = kept2

	// 3b. Hitless single-path blackhole detection (< 1 RTT–2 RTT stall shift).
	if c.checkPathStallsLocked(now) {
		lostCount++
	}

	// 4. Update Adaptive FEC strictly from receiver's pre-FEC wire loss window (wait until
	// the peer has actually ACKed past rxWireLossWindow + reorderMargin before trusting a 0% sample!).
	minAckedForZero := uint32(rxWireLossWindow + 32)
	if c.isMultiPathLocked() {
		minAckedForZero = uint32(rxWireLossWindow + 256)
	}
	if af.RxLossPermille > 0 || (c.hasLargestAcked && c.largestAcked >= minAckedForZero) {
		c.fecCtrl.ObserveLoss(float64(af.RxLossPermille) / 1000.0)
	}

	// 5. Update independent per-path BBR delivery-rate controllers.
	fecLoss := c.fecCtrl.LossRate()
	fecRatio := c.fecCtrl.Ratio()
	for pid := 0; pid < MaxPaths; pid++ {
		s := &perPath[pid]
		if s.newlyDelivered == 0 {
			continue
		}
		ps := c.paths[pid]
		if ps == nil || ps.cc == nil {
			continue
		}
		pLoss := ps.effectiveLossRate()
		if !c.isMultiPathLocked() {
			pLoss = fecLoss
		} else if fecLoss > pLoss && !ps.lossInit {
			pLoss = fecLoss
		}
		ps.cc.OnAck(
			now,
			s.newlyDelivered,
			s.sampleSentAt,
			s.sampleFirstSentAt,
			s.sampleDelivAtSend,
			s.sampleDelivTimeAtSend,
			s.sampleAppLimited,
			ps.bytesInFlight,
			pLoss,
			fecRatio,
			c.maxPktSize,
		)
	}

	return newlyAckedCount > 0 || lostCount > 0
}

func (c *Conn) requeueLostFramesLocked(frames []retransItem) {
	for _, item := range frames {
		if item.tier1 {
			if len(c.retransTier1) < maxRetransQueueLen {
				c.retransTier1 = append(c.retransTier1, item)
			}
		} else {
			if len(c.retransTier2) < maxRetransQueueLen {
				c.retransTier2 = append(c.retransTier2, item)
			}
		}
	}
}

// txLoop is the sole event-driven transmitter goroutine.
// It NEVER holds c.mu while sleeping or calling pktConn.WriteTo/WriteBatchTo, and emits ZERO packets when idle.
func (c *Conn) txLoop() {
	defer c.wg.Done()

	maxBatch := c.cfg.CoalesceMaxBatch
	if maxBatch < 2 {
		maxBatch = 2
	}
	if maxBatch > 4 {
		maxBatch = 4
	}

	var (
		timer        *time.Timer
		timerArmed   bool
		scratchPool  [4][]byte
		batchSlices  [4][]byte
	)
	for i := range scratchPool {
		scratchPool[i] = make([]byte, 0, 2048)
	}

	stopTimer := func() {
		if timer != nil && timerArmed {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timerArmed = false
		}
	}
	armTimer := func(d time.Duration) {
		if d < 0 {
			d = 0
		}
		if timer == nil {
			timer = time.NewTimer(d)
			timerArmed = true
			return
		}
		stopTimer()
		timer.Reset(d)
		timerArmed = true
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		if c.closed.Load() {
			return
		}

		// Drain as many ready packets as pacing/cwnd/queues allow before sleeping.
		var nextWake time.Duration
		var hasWake bool

		for {
			if c.closed.Load() {
				return
			}
			now := c.nowFn()
			job, waitDur, needTimer, dead := c.buildNextPacket(now, scratchPool[0][:0])
			if dead {
				go c.Close()
				return
			}
			if len(job.pkt) > 0 {
				if cap(job.pkt) > cap(scratchPool[0]) {
					scratchPool[0] = job.pkt[:0]
				}
				if job.hasDup {
					// Redundant multi-path transmission: emit simultaneously across top 2 paths!
					_, _ = job.pktConn.WriteTo(job.pkt, job.remoteAddr)
					if job.dupPktConn != nil && len(job.dupPkt) > 0 {
						_, _ = job.dupPktConn.WriteTo(job.dupPkt, job.dupRemoteAddr)
					}
					continue
				}

				// If the target PacketConn supports BatchPacketConn AND this is a bulk packet,
				// drain up to maxBatch immediately-ready packets for the same path (0ns delay!)
				// to enable Adaptive Burst Record Coalescing + sendmmsg syscall amortization.
				if job.isBulk {
					if bpc, ok := job.pktConn.(BatchPacketConn); ok {
						batchSlices[0] = job.pkt
						count := 1
						for count < maxBatch {
							nextPkt, ready := c.buildNextBulkForPath(now, scratchPool[count][:0], job.pathID)
							if !ready || len(nextPkt) == 0 {
								break
							}
							if cap(nextPkt) > cap(scratchPool[count]) {
								scratchPool[count] = nextPkt[:0]
							}
							batchSlices[count] = nextPkt
							count++
						}
						if count > 1 {
							_, _ = bpc.WriteBatchTo(batchSlices[:count], job.remoteAddr)
						} else {
							_, _ = job.pktConn.WriteTo(batchSlices[0], job.remoteAddr)
						}
						continue
					}
				}

				// Transmit completely OUTSIDE c.mu!
				_, _ = job.pktConn.WriteTo(job.pkt, job.remoteAddr)
				continue
			}
			nextWake = waitDur
			hasWake = needTimer
			break
		}

		if hasWake {
			armTimer(nextWake)
			select {
			case <-c.closeCh:
				return
			case <-c.txWakeCh:
				stopTimer()
			case <-timer.C:
				timerArmed = false
			}
		} else {
			// ZERO-IDLE-CHATTER: No unacked packets, no pending ACK, no queued data ->
			// timer completely stopped, block indefinitely with 0 wakeups and 0 bytes sent!
			stopTimer()
			select {
			case <-c.closeCh:
				return
			case <-c.txWakeCh:
			}
		}
	}
}

// buildNextBulkForPath attempts to immediately pop one more ready, non-duplicated Tier-2
// bulk packet for pathID (with 0ms wait) so txLoop can coalesce/batch bursts without ever
// stalling an interactive packet or waiting for future data.
func (c *Conn) buildNextBulkForPath(now time.Time, dst []byte, pathID uint8) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed.Load() || pathID >= MaxPaths {
		return nil, false
	}
	if len(c.pendingPathAcks) > 0 || len(c.pendingParity) > 0 || c.shouldDuplicateLocked() {
		return nil, false
	}
	if c.hasUrgentTier1Locked(now) {
		return nil, false
	}
	ps := c.paths[pathID]
	if ps == nil || !ps.active || ps.degraded {
		return nil, false
	}
	if !ps.cc.CanSend(ps.bytesInFlight) || ps.cc.PaceDelay(now, c.maxPktSize) > 0 {
		return nil, false
	}
	if len(c.retransTier2) == 0 && !c.hasReadyBulkStreamLocked(now) {
		return nil, false
	}
	ackDue := c.ackPending && (c.ackImmediate || (!c.ackDeadline.IsZero() && !now.Before(c.ackDeadline)))
	hasCtrlUpdates := c.pendingMaxData || len(c.pendingStreamWins) > 0 || len(c.pendingResets) > 0
	out, ok := c.tryBuildTier2PacketLocked(now, dst, ackDue, hasCtrlUpdates, ps, nil)
	if !ok {
		return nil, false
	}
	return out.pkt, true
}

// buildNextPacket executes the 3-tier priority QoS scheduler, multi-path path selection,
// BBR pacing check, PTO/blackhole check, and Adaptive FEC parity generation under c.mu,
// returning a wire packet ready to transmit outside the lock (or the next wakeup duration).
func (c *Conn) buildNextPacket(now time.Time, dst []byte) (job txOut, nextWait time.Duration, hasWait bool, dead bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed.Load() {
		return txOut{}, 0, false, false
	}

	// 0. Flush any pending authenticated FramePathAck replies immediately (highest priority).
	if len(c.pendingPathAcks) > 0 {
		pa := c.pendingPathAcks[0]
		c.pendingPathAcks = c.pendingPathAcks[1:]
		var target *pathState
		if pa.PathID < MaxPaths {
			target = c.paths[pa.PathID]
		}
		if target == nil {
			target = c.paths[0]
		}
		pktNum := c.nextPktNum
		c.nextPktNum++
		out := encodePacketHeader(dst, packetHeader{
			AckEliciting: false,
			PathID:       pa.PathID,
			PacketNum:    pktNum,
		})
		out = appendPathAckFrame(out, pa)
		target.txPackets++
		c.txPackets.Add(1)
		return txOut{
			pkt:        out,
			pktConn:    target.pktConn,
			remoteAddr: target.remoteAddr,
			pathID:     target.id,
		}, 0, false, false
	}

	// 0a. Path-isolated RFC 9002 Loss Detection Timer + Hitless Single-Path Blackhole Detection.
	if len(c.sentOrder) > 0 {
		keptLoss := c.sentOrder[:0]
		for _, p := range c.sentOrder {
			expired := false
			if !p.hasDup {
				pa := c.paths[p.pathID]
				if pa != nil && pa.hasLargestAcked && p.pathSeq < pa.largestAckedPathSeq {
					if now.Sub(p.sentAt) >= pa.cc.LossTimeThreshold(p.fecProtected) {
						expired = true
					}
				}
			} else {
				pa := c.paths[p.pathID]
				pb := c.paths[p.dupPathID]
				if pa != nil && pb != nil && pa.hasLargestAcked && pb.hasLargestAcked &&
					p.pathSeq < pa.largestAckedPathSeq && p.dupPathSeq < pb.largestAckedPathSeq {
					if now.Sub(p.sentAt) >= pa.cc.LossTimeThreshold(p.fecProtected) &&
						now.Sub(p.sentAt) >= pb.cc.LossTimeThreshold(p.fecProtected) {
						expired = true
					}
				}
			}
			if expired {
				delete(c.sentByNum, p.pktNum)
				c.bytesInFlight -= p.wireBytes
				if c.bytesInFlight < 0 {
					c.bytesInFlight = 0
				}
				if pa := c.paths[p.pathID]; pa != nil {
					pa.bytesInFlight -= p.wireBytes
					if pa.bytesInFlight < 0 {
						pa.bytesInFlight = 0
					}
					pa.observeOutcome(false)
				}
				if p.hasDup {
					if pb := c.paths[p.dupPathID]; pb != nil {
						pb.bytesInFlight -= p.wireBytes
						if pb.bytesInFlight < 0 {
							pb.bytesInFlight = 0
						}
						pb.observeOutcome(false)
					}
				}
				if len(p.frames) > 0 {
					c.requeueLostFramesLocked(p.frames)
					c.retransPkts.Add(1)
				}
				continue
			}
			keptLoss = append(keptLoss, p)
		}
		c.sentOrder = keptLoss
		c.checkPathStallsLocked(now)
	}

	// 0b. Check PTO timer if unacked ACK-eliciting packets are in flight.
	if c.hasAckElicitingInFlightLocked() && !c.lastAckElicitingAt.IsZero() {
		ctrlPath := c.selectControlPathLocked()
		ptoDur := ctrlPath.cc.PTO(c.ptoCount)
		if now.Sub(c.lastAckElicitingAt) >= ptoDur {
			c.ptoCount++
			if c.ptoCount >= 5 && !c.unackedSince.IsZero() &&
				now.Sub(c.unackedSince) >= 5*time.Second &&
				c.lastRxNs.Load() < c.unackedSince.UnixNano() {
				return txOut{}, 0, false, true
			}
			c.lastAckElicitingAt = now
			// Re-queue up to 4 oldest in-flight packets for tail loss recovery and retire
			// their old PacketNums so retransmitted frames carry fresh monotonic PacketNums.
			requeued := 0
			kept := c.sentOrder[:0]
			for _, sp := range c.sentOrder {
				if requeued < 4 && len(sp.frames) > 0 {
					delete(c.sentByNum, sp.pktNum)
					c.bytesInFlight -= sp.wireBytes
					if c.bytesInFlight < 0 {
						c.bytesInFlight = 0
					}
					if pa := c.paths[sp.pathID]; pa != nil {
						pa.bytesInFlight -= sp.wireBytes
						if pa.bytesInFlight < 0 {
							pa.bytesInFlight = 0
						}
					}
					if sp.hasDup {
						if pb := c.paths[sp.dupPathID]; pb != nil {
							pb.bytesInFlight -= sp.wireBytes
							if pb.bytesInFlight < 0 {
								pb.bytesInFlight = 0
							}
						}
					}
					c.requeueLostFramesLocked(sp.frames)
					c.retransPkts.Add(1)
					requeued++
					continue
				}
				kept = append(kept, sp)
			}
			c.sentOrder = kept
			if requeued == 0 {
				// Send ACK-eliciting Ping probe on best healthy path.
				pktNum := c.nextPktNum
				c.nextPktNum++
				out := encodePacketHeader(dst, packetHeader{
					AckEliciting: true,
					PathID:       ctrlPath.id,
					PacketNum:    pktNum,
				})
				out = appendPingFrame(out)
				c.recordSentPacketLocked(pktNum, ctrlPath, nil, now, len(out), true, false, 0, 0, nil)
				return txOut{
					pkt:        out,
					pktConn:    ctrlPath.pktConn,
					remoteAddr: ctrlPath.remoteAddr,
					pathID:     ctrlPath.id,
				}, 0, false, false
			}
		}
	}

	// Check whether delayed ACK timer has expired.
	ackDue := c.ackPending && (c.ackImmediate || (!c.ackDeadline.IsZero() && !now.Before(c.ackDeadline)))
	hasCtrlUpdates := c.pendingMaxData || len(c.pendingStreamWins) > 0 || len(c.pendingResets) > 0
	dupActive := c.shouldDuplicateLocked()

	// Helper to compute earliest next timer wakeup when we cannot send data right now.
	computeNextWait := func(paceWait time.Duration) (time.Duration, bool) {
		var best time.Duration
		found := false
		consider := func(d time.Duration) {
			if d < 0 {
				d = 0
			}
			if !found || d < best {
				best = d
				found = true
			}
		}
		if paceWait > 0 {
			consider(paceWait)
		}
		if c.ackPending && !c.ackDeadline.IsZero() {
			consider(c.ackDeadline.Sub(now))
		}
		if len(c.sentOrder) > 0 {
			for _, p := range c.sentOrder {
				pa := c.paths[p.pathID]
				if pa != nil && pa.hasLargestAcked && p.pathSeq < pa.largestAckedPathSeq {
					lossAt := p.sentAt.Add(pa.cc.LossTimeThreshold(p.fecProtected))
					consider(lossAt.Sub(now))
					break
				}
			}
			// Also wake up at single-path stall threshold when multi-path is active!
			if c.isMultiPathLocked() {
				var seen [MaxPaths]bool
				for _, p := range c.sentOrder {
					if !p.hasDup && p.pathID < MaxPaths && !seen[p.pathID] {
						seen[p.pathID] = true
						if pa := c.paths[p.pathID]; pa != nil && pa.active && !pa.degraded {
							stallAt := p.sentAt.Add(pathStallThreshold(pa))
							consider(stallAt.Sub(now))
						}
					}
				}
			}
		}
		if c.hasAckElicitingInFlightLocked() && !c.lastAckElicitingAt.IsZero() {
			ctrlP := c.selectControlPathLocked()
			ptoAt := c.lastAckElicitingAt.Add(ctrlP.cc.PTO(c.ptoCount))
			consider(ptoAt.Sub(now))
		}
		return best, found
	}

	// 1. Check Tier-0 FEC Parity queue (paced smoothly so parity doesn't burst the FIFO queue).
	if len(c.pendingParity) > 0 {
		pf := c.pendingParity[0]
		estSize := basePktHeaderLen + fecParityHdrLen + len(pf.Payload)
		pPath, wait, _ := c.selectBulkPathLocked(now, estSize)
		if pPath == nil && wait > 0 {
			if !ackDue && !hasCtrlUpdates && !c.hasUrgentTier1Locked(now) {
				w, ok := computeNextWait(wait)
				return txOut{}, w, ok, false
			}
		} else if pPath != nil {
			c.pendingParity = c.pendingParity[1:]
			pktNum := c.nextPktNum
			c.nextPktNum++
			out := encodePacketHeader(dst, packetHeader{
				AckEliciting: false,
				PathID:       pPath.id,
				PacketNum:    pktNum,
			})
			out = appendFECParityFrame(out, pf)
			pPath.cc.CommitPacedSend(now, len(out))
			res := txOut{
				pkt:        out,
				pktConn:    pPath.pktConn,
				remoteAddr: pPath.remoteAddr,
				pathID:     pPath.id,
			}
			var dupP *pathState
			if dupActive {
				p1, p2 := c.selectTopTwoPathsLocked()
				if p2 != nil && p2.id != pPath.id {
					dupP = p2
				} else if p1 != nil && p1.id != pPath.id {
					dupP = p1
				}
				if dupP != nil {
					dupBuf := append([]byte(nil), out...)
					dupBuf[1] = dupP.id
					dupP.cc.CommitPacedSend(now, len(dupBuf))
					res.hasDup = true
					res.dupPkt = dupBuf
					res.dupPktConn = dupP.pktConn
					res.dupRemoteAddr = dupP.remoteAddr
					res.dupPathID = dupP.id
				}
			}
			// Track parity packet in sentByNum/sentOrder (ackEliciting=false, frames=nil) so BBR
			// measures exact delivered wire bytes (data + parity) on the exact path parity traversed,
			// without ever retransmitting lost parity or triggering PTO!
			c.recordSentPacketLocked(pktNum, pPath, dupP, now, len(out), false, false, 0, 0, nil)
			return res, 0, false, false
		}
	}

	// 2. Check Tier-1 Interactive Priority (strictly ahead of Tier-2 bulk; bypasses pacer for small packets!).
	tier1PaceWait := time.Duration(0)
	if out, ok, pWait := c.tryBuildTier1PacketLocked(now, dst, ackDue, hasCtrlUpdates, dupActive); ok {
		return out, 0, false, false
	} else if pWait > 0 {
		tier1PaceWait = pWait
	}

	// 3. Check Tier-2 Bulk (retransmits first, then DRR bulk streams) subject to per-path BBR CWND + Pacing.
	hasTier2 := len(c.retransTier2) > 0 || c.hasReadyBulkStreamLocked(now)
	bulkPaceWait := time.Duration(0)
	if hasTier2 {
		if dupActive {
			p1, p2 := c.selectTopTwoPathsLocked()
			if p1 != nil && p1.cc.CanSend(p1.bytesInFlight) && (p2 == nil || p2.cc.CanSend(p2.bytesInFlight)) {
				wait := p1.cc.PaceDelay(now, c.maxPktSize)
				if p2 != nil {
					if w2 := p2.cc.PaceDelay(now, c.maxPktSize); w2 > wait {
						wait = w2
					}
				}
				if wait == 0 {
					if out, ok := c.tryBuildTier2PacketLocked(now, dst, ackDue, hasCtrlUpdates, p1, p2); ok {
						return out, 0, false, false
					}
				} else {
					bulkPaceWait = wait
				}
			}
		} else {
			bPath, wait, _ := c.selectBulkPathLocked(now, c.maxPktSize)
			if bPath != nil {
				if out, ok := c.tryBuildTier2PacketLocked(now, dst, ackDue, hasCtrlUpdates, bPath, nil); ok {
					return out, 0, false, false
				}
			} else if wait > 0 {
				bulkPaceWait = wait
			}
		}
		if bulkPaceWait > 0 && !ackDue && !hasCtrlUpdates {
			wait := bulkPaceWait
			if tier1PaceWait > 0 && tier1PaceWait < wait {
				wait = tier1PaceWait
			}
			w, ok := computeNextWait(wait)
			return txOut{}, w, ok, false
		}
	}

	// 4. Tier-0 Pure Control / ACK packet (ALWAYS bypasses data pacer and CWND!).
	if ackDue || hasCtrlUpdates {
		out := c.buildControlOnlyPacketLocked(now, dst, ackDue, hasCtrlUpdates, dupActive)
		if len(out.pkt) > 0 {
			return out, 0, false, false
		}
	}

	// 5. Periodic recovery probe for degraded secondary paths ONLY while active traffic exists
	// (strictly 0 probes when idle — Zero-Idle-Chatter preserved!).
	if c.isMultiPathLocked() && (len(c.sentOrder) > 0 || hasTier2) {
		for i := 0; i < MaxPaths; i++ {
			p := c.paths[i]
			if p != nil && p.active && p.degraded && now.Sub(p.lastProbeAt) >= pathProbeInterval {
				p.lastProbeAt = now
				pktNum := c.nextPktNum
				c.nextPktNum++
				out := encodePacketHeader(dst, packetHeader{
					AckEliciting: true,
					PathID:       p.id,
					PacketNum:    pktNum,
				})
				out = appendPingFrame(out)
				p.txPackets++
				c.txPackets.Add(1)
				return txOut{
					pkt:        out,
					pktConn:    p.pktConn,
					remoteAddr: p.remoteAddr,
					pathID:     p.id,
				}, 0, false, false
			}
		}
	}

	// Nothing ready to transmit right now; if stalled by empty send buffers or peer
	// flow-control (MaxData/MaxStreamData), mark in-flight BBR samples app-limited so
	// stall intervals never poison BtlBw downward.
	wait := tier1PaceWait
	if bulkPaceWait > 0 && (wait == 0 || bulkPaceWait < wait) {
		wait = bulkPaceWait
	}
	if wait == 0 && c.isAppOrFlowControlLimitedLocked() {
		for i := 0; i < MaxPaths; i++ {
			if p := c.paths[i]; p != nil && p.active && p.cc != nil && p.bytesInFlight > 0 {
				p.cc.MarkAppLimited(p.bytesInFlight)
			}
		}
	}
	w, ok := computeNextWait(wait)
	return txOut{}, w, ok, false
}

func (c *Conn) hasUrgentTier1Locked(now time.Time) bool {
	if len(c.retransTier1) > 0 {
		return true
	}
	connAvail := c.connAvailSendLocked()
	for _, st := range c.streams {
		st.mu.Lock()
		ready := st.isInteractiveLocked(now) && st.hasSendableDataLocked(connAvail)
		st.mu.Unlock()
		if ready {
			return true
		}
	}
	return false
}

func (c *Conn) hasReadyBulkStreamLocked(now time.Time) bool {
	connAvail := c.connAvailSendLocked()
	for _, id := range c.drrOrder {
		st := c.streams[id]
		if st == nil {
			continue
		}
		st.mu.Lock()
		ready := !st.isInteractiveLocked(now) && st.hasSendableDataLocked(connAvail)
		st.mu.Unlock()
		if ready {
			return true
		}
	}
	return false
}

func (c *Conn) connAvailSendLocked() uint64 {
	if c.connBytesSent >= c.connSendLimit {
		return 0
	}
	return c.connSendLimit - c.connBytesSent
}

func (c *Conn) appendPendingControlFramesLocked(body []byte, maxBody int, now time.Time, includeAck, includeCtrl bool) ([]byte, []retransItem, bool) {
	var retrans []retransItem
	ackEliciting := false

	if includeAck && c.ackPending {
		af := c.buildAckFrameLocked(now)
		est := 1 + 4 + varintLen(af.AckDelayUs) + 2 + 8 + 1 + len(af.ExtraBitmaps)*8 + len(af.ExtraRanges)*4
		if len(body)+est <= maxBody {
			body = appendAckFrame(body, af)
			c.ackPending = false
			c.ackImmediate = false
			c.ackDeadline = time.Time{}
			c.ackElicitingSince = 0
		}
	}

	if includeCtrl {
		if c.pendingMaxData {
			need := 1 + varintLen(c.pendingMaxDataVal)
			if len(body)+need <= maxBody {
				body = appendMaxDataFrame(body, c.pendingMaxDataVal)
				retrans = append(retrans, retransItem{kind: retransMaxData, val: c.pendingMaxDataVal, tier1: true})
				c.pendingMaxData = false
				ackEliciting = true
			}
		}
		for len(c.pendingStreamWins) > 0 {
			sw := c.pendingStreamWins[0]
			need := 1 + varintLen(sw.streamID) + varintLen(sw.maxData)
			if len(body)+need > maxBody {
				break
			}
			body = appendMaxStreamDataFrame(body, sw.streamID, sw.maxData)
			retrans = append(retrans, retransItem{kind: retransMaxStreamData, streamID: sw.streamID, val: sw.maxData, tier1: true})
			c.pendingStreamWins = c.pendingStreamWins[1:]
			ackEliciting = true
		}
		for len(c.pendingResets) > 0 {
			sid := c.pendingResets[0]
			need := 1 + varintLen(sid) + 1
			if len(body)+need > maxBody {
				break
			}
			body = appendStreamResetFrame(body, sid, 0)
			retrans = append(retrans, retransItem{kind: retransStreamReset, streamID: sid, val: 0, tier1: true})
			c.pendingResets = c.pendingResets[1:]
			ackEliciting = true
		}
	}

	return body, retrans, ackEliciting
}

func (c *Conn) buildControlOnlyPacketLocked(now time.Time, dst []byte, ackDue, hasCtrl, dupActive bool) txOut {
	maxBody := c.maxPktSize - basePktHeaderLen
	var bodyScratch [512]byte
	body, retrans, ackEliciting := c.appendPendingControlFramesLocked(bodyScratch[:0], maxBody, now, ackDue, hasCtrl)
	if len(body) == 0 {
		return txOut{}
	}
	target := c.selectControlPathLocked()
	var dupTarget *pathState
	if dupActive {
		p1, p2 := c.selectTopTwoPathsLocked()
		if p1 != nil {
			target = p1
		}
		if p2 != nil && p2.id != target.id {
			dupTarget = p2
		}
	}

	pktNum := c.nextPktNum
	c.nextPktNum++
	out := encodePacketHeader(dst, packetHeader{
		AckEliciting: ackEliciting,
		PathID:       target.id,
		PacketNum:    pktNum,
	})
	out = append(out, body...)

	res := txOut{
		pkt:        out,
		pktConn:    target.pktConn,
		remoteAddr: target.remoteAddr,
		pathID:     target.id,
	}
	if dupTarget != nil {
		dupBuf := append([]byte(nil), out...)
		dupBuf[1] = dupTarget.id
		res.hasDup = true
		res.dupPkt = dupBuf
		res.dupPktConn = dupTarget.pktConn
		res.dupRemoteAddr = dupTarget.remoteAddr
		res.dupPathID = dupTarget.id
	}

	if ackEliciting {
		c.recordSentPacketLocked(pktNum, target, dupTarget, now, len(out), true, false, 0, 0, retrans)
	} else {
		target.txPackets++
		if dupTarget != nil {
			dupTarget.txPackets++
		}
		c.txPackets.Add(1)
	}
	return res
}

// tryBuildTier1PacketLocked emits a Tier-1 interactive packet (retransmits or small/low-backlog stream data),
// bypassing bulk pacer queues for crisp interactive latency under heavy bulk load.
func (c *Conn) tryBuildTier1PacketLocked(now time.Time, dst []byte, ackDue, hasCtrl, dupActive bool) (txOut, bool, time.Duration) {
	target := c.selectTier1PathLocked()
	var dupTarget *pathState
	if dupActive {
		p1, p2 := c.selectTopTwoPathsLocked()
		if p1 != nil {
			target = p1
		}
		if p2 != nil && p2.id != target.id {
			dupTarget = p2
		}
	}

	// Small priority cwnd slack (+8 KiB) ensures interactive 64B pings never stall behind bulk cwnd.
	if target.bytesInFlight > target.cc.cwndBytes+8*1024 {
		return txOut{}, false, 0
	}

	maxBody := c.maxPktSize - basePktHeaderLen
	// Reserve headroom for piggybacked ACK/control frames without consuming them prematurely!
	ctrlReserve := 0
	if ackDue || c.ackPending || hasCtrl {
		ctrlReserve = 64
		if c.isMultiPathLocked() {
			ctrlReserve = 96
		}
	}
	availForData := maxBody - ctrlReserve
	if availForData < 64 {
		availForData = maxBody
	}

	var picked []retransItem
	var minPaceWait time.Duration

	// 1a. Tier-1 retransmit queue first.
	if len(c.retransTier1) > 0 {
		used := 0
		for len(c.retransTier1) > 0 {
			item := c.retransTier1[0]
			switch item.kind {
			case retransStreamData:
				need := streamFrameOverhead(item.streamData.StreamID, item.streamData.Offset, len(item.streamData.Data), true) + len(item.streamData.Data)
				if used+need > availForData {
					if len(picked) > 0 {
						goto build
					}
					avail := availForData - used - streamFrameOverhead(item.streamData.StreamID, item.streamData.Offset, availForData, true)
					if avail <= 0 {
						goto build
					}
					first := streamDataFrame{
						StreamID: item.streamData.StreamID,
						Offset:   item.streamData.Offset,
						FIN:      false,
						Data:     item.streamData.Data[:avail],
					}
					c.retransTier1[0].streamData.Offset += uint64(avail)
					c.retransTier1[0].streamData.Data = item.streamData.Data[avail:]
					picked = append(picked, retransItem{kind: retransStreamData, streamData: first, tier1: true})
					goto build
				}
				c.retransTier1 = c.retransTier1[1:]
				picked = append(picked, item)
				used += need
			case retransMaxData:
				c.retransTier1 = c.retransTier1[1:]
				need := 1 + varintLen(item.val)
				if used+need <= availForData {
					picked = append(picked, item)
					used += need
				}
			case retransMaxStreamData:
				c.retransTier1 = c.retransTier1[1:]
				need := 1 + varintLen(item.streamID) + varintLen(item.val)
				if used+need <= availForData {
					picked = append(picked, item)
					used += need
				}
			case retransStreamReset:
				c.retransTier1 = c.retransTier1[1:]
				need := 1 + varintLen(item.streamID) + 1
				if used+need <= availForData {
					picked = append(picked, item)
					used += need
				}
			}
		}
	}

	// 1b. Ready Tier-1 interactive streams (round-robin across interactive streams).
	if len(picked) == 0 && len(c.drrOrder) > 0 {
		connAvail := c.connAvailSendLocked()
		nStreams := len(c.drrOrder)
		for i := 0; i < nStreams; i++ {
			idx := (c.tier1RRIdx + i) % nStreams
			st := c.streams[c.drrOrder[idx]]
			if st == nil {
				continue
			}
			st.mu.Lock()
			if !st.isInteractiveLocked(now) || !st.hasSendableDataLocked(connAvail) {
				st.mu.Unlock()
				continue
			}
			// Check pacing only if this interactive burst is large (> 256B); small interactive
			// packets (64B pings, DNS, TLS handshakes, SSH) fly out immediately!
			bufLen := st.sendBufLenLocked()
			isSmall := bufLen <= 256
			if !isSmall {
				if w := target.cc.PaceDelay(now, min(bufLen, availForData)+basePktHeaderLen); w > 0 {
					if minPaceWait == 0 || w < minPaceWait {
						minPaceWait = w
					}
					st.mu.Unlock()
					continue
				}
			}
			hdrEst := streamFrameOverhead(st.id, st.sendBaseOff, availForData, false)
			maxData := availForData - hdrEst
			sf, ok := st.popSendFrameLocked(maxData, connAvail, now)
			doneClosed := ok && sf.FIN && st.closed
			st.mu.Unlock()
			if !ok {
				continue
			}
			if doneClosed {
				c.removeStreamLocked(st.id)
			}
			if len(c.drrOrder) > 0 {
				c.tier1RRIdx = (idx + 1) % len(c.drrOrder)
			}
			c.connBytesSent += uint64(len(sf.Data))
			picked = append(picked, retransItem{kind: retransStreamData, streamData: sf, tier1: true})
			break
		}
	}

build:
	if len(picked) == 0 {
		return txOut{}, false, minPaceWait
	}

	var bodyBuf [2048]byte
	body := bodyBuf[:0]
	var retrans []retransItem

	// Now that we are guaranteed to emit a packet, piggyback pending ACK/control frames.
	body, ctrlRetrans, _ := c.appendPendingControlFramesLocked(body, maxBody-availForData+64, now, ackDue || c.ackPending, hasCtrl)
	retrans = append(retrans, ctrlRetrans...)

	for i, item := range picked {
		isLast := i == len(picked)-1
		switch item.kind {
		case retransStreamData:
			body = appendStreamDataFrame(body, item.streamData, !isLast)
		case retransMaxData:
			body = appendMaxDataFrame(body, item.val)
		case retransMaxStreamData:
			body = appendMaxStreamDataFrame(body, item.streamID, item.val)
		case retransStreamReset:
			body = appendStreamResetFrame(body, item.streamID, item.val)
		}
		retrans = append(retrans, item)
	}

	pktNum := c.nextPktNum
	c.nextPktNum++
	out := encodePacketHeader(dst, packetHeader{
		AckEliciting: true,
		PathID:       target.id,
		PacketNum:    pktNum,
	})
	out = append(out, body...)
	target.cc.CommitPacedSend(now, len(out))

	res := txOut{
		pkt:        out,
		pktConn:    target.pktConn,
		remoteAddr: target.remoteAddr,
		pathID:     target.id,
	}
	if dupTarget != nil {
		dupBuf := append([]byte(nil), out...)
		dupBuf[1] = dupTarget.id
		dupTarget.cc.CommitPacedSend(now, len(dupBuf))
		res.hasDup = true
		res.dupPkt = dupBuf
		res.dupPktConn = dupTarget.pktConn
		res.dupRemoteAddr = dupTarget.remoteAddr
		res.dupPathID = dupTarget.id
	}

	c.recordSentPacketLocked(pktNum, target, dupTarget, now, len(out), true, false, 0, 0, retrans)
	return res, true, 0
}

// tryBuildTier2PacketLocked emits a Tier-2 bulk packet (retransmits first, then DRR bulk streams)
// with Adaptive FEC tagging when wire loss >= 1% or profile == "rescue".
func (c *Conn) tryBuildTier2PacketLocked(now time.Time, dst []byte, ackDue, hasCtrl bool, target, dupTarget *pathState) (txOut, bool) {
	if target == nil {
		target = c.paths[0]
	}
	if dupTarget != nil && dupTarget.id == target.id {
		dupTarget = nil
	}

	fecK, fecM := c.fecCtrl.Params()
	useFEC := fecK > 0 && fecM > 0

	// Reserve fecSizeReserve bytes when FEC is active so parity packets strictly fit maxPktSize!
	maxBody := c.maxPktSize - basePktHeaderLen
	if useFEC {
		maxBody = c.maxPktSize - fecSizeReserve
	}
	if maxBody < 64 {
		maxBody = 64
	}

	ctrlReserve := 0
	if ackDue || c.ackPending || hasCtrl {
		ctrlReserve = 64
		if c.isMultiPathLocked() {
			ctrlReserve = 96
		}
	}
	availForData := maxBody - ctrlReserve
	if availForData < 64 {
		availForData = maxBody
	}

	var sf streamDataFrame
	addedPayload := false
	isRetransPkt := false

	// 2a. Bulk retransmissions first (surgical recovery unblocks receiver reassembly immediately).
	for len(c.retransTier2) > 0 && !addedPayload {
		item := c.retransTier2[0]
		if item.kind != retransStreamData {
			c.retransTier2 = c.retransTier2[1:]
			continue
		}
		hdrEst := streamFrameOverhead(item.streamData.StreamID, item.streamData.Offset, len(item.streamData.Data), false)
		avail := availForData - hdrEst
		if avail <= 0 {
			break
		}
		if len(item.streamData.Data) <= avail {
			sf = item.streamData
			c.retransTier2 = c.retransTier2[1:]
		} else {
			sf = streamDataFrame{
				StreamID: item.streamData.StreamID,
				Offset:   item.streamData.Offset,
				FIN:      false,
				Data:     item.streamData.Data[:avail],
			}
			c.retransTier2[0].streamData.Offset += uint64(avail)
			c.retransTier2[0].streamData.Data = item.streamData.Data[avail:]
		}
		addedPayload = true
		isRetransPkt = true
	}

	// 2b. Fair Deficit Round Robin (DRR) across active Tier-2 bulk streams.
	if !addedPayload && len(c.drrOrder) > 0 {
		connAvail := c.connAvailSendLocked()
		quantum := availForData
		checked := 0
		for checked < len(c.drrOrder) {
			sid := c.drrOrder[0]
			c.drrOrder = append(c.drrOrder[1:], sid)
			checked++

			st := c.streams[sid]
			if st == nil {
				continue
			}
			st.mu.Lock()
			if st.isInteractiveLocked(now) || !st.hasSendableDataLocked(connAvail) {
				st.mu.Unlock()
				continue
			}
			// Standard DRR (Shreedhar & Varghese): add quantum each visit (bounded to 2*quantum)
			// so full-MTU packets are emitted every round without emitting tiny remainder packets.
			st.drrDeficit += quantum
			if st.drrDeficit > 2*quantum {
				st.drrDeficit = 2 * quantum
			}
			hdrEst := streamFrameOverhead(st.id, st.sendBaseOff, availForData, false)
			maxData := availForData - hdrEst
			if maxData > st.drrDeficit {
				maxData = st.drrDeficit
			}
			var ok bool
			sf, ok = st.popSendFrameLocked(maxData, connAvail, now)
			if ok {
				st.drrDeficit -= len(sf.Data)
			}
			doneClosed := ok && sf.FIN && st.closed
			st.mu.Unlock()
			if !ok {
				continue
			}
			if doneClosed {
				c.removeStreamLocked(st.id)
			}
			c.connBytesSent += uint64(len(sf.Data))
			addedPayload = true
			break
		}
	}

	if !addedPayload {
		return txOut{}, false
	}

	var bodyBuf [2048]byte
	body := bodyBuf[:0]
	var retrans []retransItem

	// Now guaranteed to emit: piggyback pending ACK/control frames within the reserved headroom.
	sfLen := streamFrameOverhead(sf.StreamID, sf.Offset, len(sf.Data), false) + len(sf.Data)
	ctrlBudget := maxBody - sfLen
	if ctrlBudget > 0 {
		var ctrlRetrans []retransItem
		body, ctrlRetrans, _ = c.appendPendingControlFramesLocked(body, ctrlBudget, now, ackDue || c.ackPending, hasCtrl)
		retrans = append(retrans, ctrlRetrans...)
	}
	body = appendStreamDataFrame(body, sf, false)
	retrans = append(retrans, retransItem{kind: retransStreamData, streamData: sf, tier1: false})

	// Don't wrap retransmissions inside FEC (keep retransmit recovery latency minimal at 3-pkt threshold).
	applyFEC := useFEC && !isRetransPkt
	pktNum := c.nextPktNum
	c.nextPktNum++

	hdr := packetHeader{
		AckEliciting: true,
		PathID:       target.id,
		PacketNum:    pktNum,
	}
	if applyFEC {
		gid, shardIdx, outK, outM := c.fecTX.BeginShard(fecK, fecM)
		hdr.HasFEC = true
		hdr.FECGroupID = gid
		hdr.FECShard = shardIdx
		hdr.FECData = outK
		hdr.FECParity = outM
	}

	out := encodePacketHeader(dst, hdr)
	out = append(out, body...)

	if applyFEC {
		if parities := c.fecTX.CommitShard(pktNum, body); len(parities) > 0 {
			c.pendingParity = append(c.pendingParity, parities...)
		} else if sf.FIN {
			// Protect tail FIN packet immediately in 0 extra RTT without waiting for full K shards.
			if parities := c.fecTX.FlushPartial(); len(parities) > 0 {
				c.pendingParity = append(c.pendingParity, parities...)
			}
		}
	}

	target.cc.CommitPacedSend(now, len(out))
	res := txOut{
		pkt:        out,
		pktConn:    target.pktConn,
		remoteAddr: target.remoteAddr,
		pathID:     target.id,
		isBulk:     true,
	}
	if dupTarget != nil {
		dupBuf := append([]byte(nil), out...)
		dupBuf[1] = dupTarget.id
		dupTarget.cc.CommitPacedSend(now, len(dupBuf))
		res.hasDup = true
		res.dupPkt = dupBuf
		res.dupPktConn = dupTarget.pktConn
		res.dupRemoteAddr = dupTarget.remoteAddr
		res.dupPathID = dupTarget.id
	}

	c.recordSentPacketLocked(pktNum, target, dupTarget, now, len(out), true, applyFEC, fecK, fecM, retrans)
	return res, true
}

func (c *Conn) hasAckElicitingInFlightLocked() bool {
	for _, sp := range c.sentOrder {
		if sp.ackEliciting {
			return true
		}
	}
	return false
}

// isAppOrFlowControlLimitedLocked reports whether the sender currently has no sendable
// queued stream data (empty send buffers OR blocked by peer MaxData / MaxStreamData).
func (c *Conn) isAppOrFlowControlLimitedLocked() bool {
	if len(c.retransTier1) > 0 || len(c.retransTier2) > 0 {
		return false
	}
	connAvail := c.connAvailSendLocked()
	if connAvail == 0 {
		return true
	}
	for _, st := range c.streams {
		if st == nil {
			continue
		}
		st.mu.Lock()
		hasSendable := !st.resetSent && st.sendRing.Len() > 0 && st.sendBaseOff < st.sendLimit
		st.mu.Unlock()
		if hasSendable {
			return false
		}
	}
	return true
}

func (c *Conn) recordSentPacketLocked(pktNum uint32, target, dupTarget *pathState, now time.Time, wireBytes int, ackEliciting, fecProtected bool, fecK, fecM int, frames []retransItem) {
	if target == nil {
		target = c.paths[0]
	}
	target.txPackets++
	if dupTarget != nil {
		dupTarget.txPackets++
	}
	c.txPackets.Add(1)
	pSeq := target.nextPathSeq
	target.nextPathSeq++
	delivBytes, delivTime, firstSent := target.cc.OnPacketSent(now, target.bytesInFlight)
	// App-limited when in-flight is genuinely below BDP (< 25% of 2*BDP CWND or < 8 packets)
	// OR when sender has no remaining queued stream data / is blocked by peer flow control.
	appOrFCLimited := c.isAppOrFlowControlLimitedLocked()
	minFullInFlight := target.cc.cwndBytes / 4
	if min8 := 8 * c.maxPktSize; minFullInFlight < min8 {
		minFullInFlight = min8
	}
	isAppLimited := appOrFCLimited || target.bytesInFlight < minFullInFlight
	if appOrFCLimited {
		target.cc.MarkAppLimited(target.bytesInFlight + wireBytes)
	}
	sp := &sentPacket{
		pktNum:          pktNum,
		pathID:          target.id,
		pathSeq:         pSeq,
		sentAt:          now,
		wireBytes:       wireBytes,
		ackEliciting:    ackEliciting,
		delivAtSend:     delivBytes,
		delivTimeAtSend: delivTime,
		firstSentAt:     firstSent,
		isAppLimited:    isAppLimited,
		fecProtected:    fecProtected,
		fecK:            fecK,
		fecM:            fecM,
		frames:          frames,
	}
	target.bytesInFlight += wireBytes

	if dupTarget != nil && dupTarget.id != target.id {
		dSeq := dupTarget.nextPathSeq
		dupTarget.nextPathSeq++
		dDeliv, dTime, dFirst := dupTarget.cc.OnPacketSent(now, dupTarget.bytesInFlight)
		minFullDup := dupTarget.cc.cwndBytes / 4
		if min8 := 8 * c.maxPktSize; minFullDup < min8 {
			minFullDup = min8
		}
		if appOrFCLimited {
			dupTarget.cc.MarkAppLimited(dupTarget.bytesInFlight + wireBytes)
		}
		sp.hasDup = true
		sp.dupPathID = dupTarget.id
		sp.dupPathSeq = dSeq
		sp.dupDelivAtSend = dDeliv
		sp.dupDelivTimeAtSend = dTime
		sp.dupFirstSentAt = dFirst
		sp.dupAppLimited = appOrFCLimited || dupTarget.bytesInFlight < minFullDup
		dupTarget.bytesInFlight += wireBytes
	}

	c.sentByNum[pktNum] = sp
	c.sentOrder = append(c.sentOrder, sp)
	c.bytesInFlight += wireBytes
	if ackEliciting {
		c.lastAckElicitingAt = now
		if c.unackedSince.IsZero() {
			c.unackedSince = now
		}
	}
}
