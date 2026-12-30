package tcpstate

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// Linux Ubuntu 24.04/26.04 TCP/IP header profile constants.
const (
	LinuxTTL           uint8  = 64
	LinuxHopLimit      uint8  = 64
	LinuxTOS           uint8  = 0 // DSCP=0, ECN=0
	LinuxTrafficClass  uint8  = 0 // DSCP=0, ECN=0
	LinuxWScale                uint8  = 7     // 128x window scaling
	LinuxInitWindow            uint16 = 64240
	LinuxScaledWinBase         uint16 = 502   // 502 * 128 = 64256 bytes (initial handshake window)
	LinuxAutotuneScaledWinBase uint16 = 49152 // 49152 * 128 = 6291456 bytes (Ubuntu tcp_rmem max)

	DefaultIfaceMTU = 1500
	DefaultMSSIPv4  = 1460
	DefaultMSSIPv6  = 1440
	MinMSS          = 536

	TCPOptionKindEnd           = 0
	TCPOptionKindNop           = 1
	TCPOptionKindMSS           = 2
	TCPOptionKindWindowScale   = 3
	TCPOptionKindSACKPermitted = 4
	TCPOptionKindTimestamps    = 8

	// DataOptionsLen is the exact wire length of [NOP, NOP, Timestamps(10)] on data/ACK segments.
	DataOptionsLen = 12
	// SynOptionsLen is the exact wire length of [MSS(4), SACKPerm(2), TS(10), NOP(1), WScale(3)] on SYN/SYN-ACK.
	SynOptionsLen = 20

	// Linux delayed-ACK thresholds.
	DelayedAckSegments  = 2
	DataModeAckSegments = 16
	DelayedAckTimeout   = 40 * time.Millisecond
)

// State represents the Shadow TCP connection state.
type State uint8

const (
	StateClosed State = iota
	StateSynSent
	StateSynReceived
	StateEstablished
	StateFinWait1
	StateCloseWait
)

// String returns the standard RFC 793 state name.
func (s State) String() string {
	switch s {
	case StateClosed:
		return "CLOSED"
	case StateSynSent:
		return "SYN_SENT"
	case StateSynReceived:
		return "SYN_RECEIVED"
	case StateEstablished:
		return "ESTABLISHED"
	case StateFinWait1:
		return "FIN_WAIT_1"
	case StateCloseWait:
		return "CLOSE_WAIT"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", uint8(s))
	}
}

// TCPFlags holds the 9 TCP header flag bits.
type TCPFlags struct {
	FIN bool
	SYN bool
	RST bool
	PSH bool
	ACK bool
	URG bool
	ECE bool
	CWR bool
	NS  bool
}

// Segment is an OS-agnostic representation of a single L3/L4 TCP segment.
type Segment struct {
	Local  netip.AddrPort
	Remote netip.AddrPort

	// L3 Linux profile metadata (populated on TX).
	IPv4ID     uint16
	IPv4TTL    uint8
	IPv4DF     bool
	IPv4TOS    uint8
	IPv6HopLim uint8
	IPv6TC     uint8
	IPv6Flow   uint32

	// L4 TCP fields.
	Seq    uint32
	Ack    uint32
	Window uint16
	Flags  TCPFlags
	MSS    uint16
	WScale uint8
	SACKOK bool
	HasTS  bool
	TSVal  uint32
	TSEcr  uint32

	// Optional anti-DPI desync flag: when true, raw codecs intentionally corrupt the TCP
	// checksum (used ONLY by ttl_poison decoy segments in poison_mode="badsum").
	CorruptTCPChecksum bool

	Payload []byte
}

// FlowKey returns the canonical FlowKey for this segment.
func (s Segment) FlowKey() FlowKey {
	return NewFlowKey(s.Local, s.Remote)
}

// Clone returns a deep copy of the segment including its Payload slice.
func (s Segment) Clone() Segment {
	cp := s
	if len(s.Payload) > 0 {
		cp.Payload = make([]byte, len(s.Payload))
		copy(cp.Payload, s.Payload)
	} else {
		cp.Payload = nil
	}
	return cp
}

// EncodeTCPOptions serializes TCP header options in exact Linux kernel order:
//   - SYN / SYN-ACK: MSS(4) -> SACKPermitted(2) -> Timestamps(10) -> NOP(1) -> WindowScale(3) [20B]
//   - Data / ACK / FIN: NOP(1) -> NOP(1) -> Timestamps(10) [12B]
//   - RST: empty [0B]
func EncodeTCPOptions(seg Segment) []byte {
	if seg.Flags.RST {
		return nil
	}
	if seg.Flags.SYN {
		b := make([]byte, SynOptionsLen)
		// 1. MSS (Kind=2, Len=4)
		b[0] = TCPOptionKindMSS
		b[1] = 4
		binary.BigEndian.PutUint16(b[2:4], seg.MSS)
		// 2. SACK Permitted (Kind=4, Len=2)
		b[4] = TCPOptionKindSACKPermitted
		b[5] = 2
		// 3. Timestamps (Kind=8, Len=10)
		b[6] = TCPOptionKindTimestamps
		b[7] = 10
		binary.BigEndian.PutUint32(b[8:12], seg.TSVal)
		binary.BigEndian.PutUint32(b[12:16], seg.TSEcr)
		// 4. NOP (Kind=1)
		b[16] = TCPOptionKindNop
		// 5. Window Scale (Kind=3, Len=3)
		b[17] = TCPOptionKindWindowScale
		b[18] = 3
		b[19] = seg.WScale
		return b
	}
	if !seg.HasTS {
		return nil
	}
	b := make([]byte, DataOptionsLen)
	// NOP, NOP, Timestamps
	b[0] = TCPOptionKindNop
	b[1] = TCPOptionKindNop
	b[2] = TCPOptionKindTimestamps
	b[3] = 10
	binary.BigEndian.PutUint32(b[4:8], seg.TSVal)
	binary.BigEndian.PutUint32(b[8:12], seg.TSEcr)
	return b
}

// ParsedTCPOptions contains fields parsed from raw TCP option bytes.
type ParsedTCPOptions struct {
	MSS    uint16
	WScale uint8
	SACKOK bool
	HasTS  bool
	TSVal  uint32
	TSEcr  uint32
}

// DecodeTCPOptions parses raw TCP option bytes per RFC 793 / RFC 7323.
func DecodeTCPOptions(raw []byte) ParsedTCPOptions {
	var out ParsedTCPOptions
	for i := 0; i < len(raw); {
		kind := raw[i]
		if kind == TCPOptionKindEnd {
			break
		}
		if kind == TCPOptionKindNop {
			i++
			continue
		}
		if i+1 >= len(raw) {
			break
		}
		length := int(raw[i+1])
		if length < 2 || i+length > len(raw) {
			break
		}
		data := raw[i+2 : i+length]
		switch kind {
		case TCPOptionKindMSS:
			if len(data) == 2 {
				out.MSS = binary.BigEndian.Uint16(data)
			}
		case TCPOptionKindWindowScale:
			if len(data) == 1 {
				out.WScale = data[0]
			}
		case TCPOptionKindSACKPermitted:
			if length == 2 {
				out.SACKOK = true
			}
		case TCPOptionKindTimestamps:
			if len(data) == 8 {
				out.HasTS = true
				out.TSVal = binary.BigEndian.Uint32(data[0:4])
				out.TSEcr = binary.BigEndian.Uint32(data[4:8])
			}
		}
		i += length
	}
	return out
}

// Modular 32-bit TCP sequence number comparisons (RFC 793 / RFC 1323).
func SeqBefore(a, b uint32) bool        { return int32(a-b) < 0 }
func SeqBeforeOrEqual(a, b uint32) bool { return int32(a-b) <= 0 }
func SeqAfter(a, b uint32) bool         { return int32(a-b) > 0 }
func SeqAfterOrEqual(a, b uint32) bool  { return int32(a-b) >= 0 }

// TCBOptions configures a new TCP Control Block.
type TCBOptions struct {
	IfaceMTU int              // Interface L3 MTU (default 1500)
	Now      func() time.Time // Optional clock override for deterministic tests
}

// StateSnapshot captures the exact wire state of a TCB for atomic handoff
// between HandshakeConn and Data Mode.
type StateSnapshot struct {
	Key        FlowKey
	State      State
	SndNxt     uint32
	RcvNxt     uint32
	TSVal      uint32
	TSEcr      uint32
	PeerTSVal  uint32
	HasPeerTS  bool
	IPv4ID     uint16
	IPv6Flow   uint32
	LocalMSS   uint16
	PeerMSS    uint16
	WScale     uint8
	TSBase     uint32
	TSStart    time.Time
}

// TCB (TCP Control Block) maintains per-4-tuple Linux-matching Shadow TCP state.
type TCB struct {
	mu sync.Mutex

	key   FlowKey
	state State
	now   func() time.Time

	isn              uint32
	sndNxt           uint32
	rcvNxt           uint32
	dataModeStartSeq uint32
	hasDataStart     bool

	tsStart   time.Time
	tsBase    uint32
	lastTSVal uint32
	peerTSVal uint32
	hasPeerTS bool

	ipv4ID   uint16
	ipv6Flow uint32

	localMSS uint16
	peerMSS  uint16
	wscale   uint8

	rxQueueBytes    int
	rxDataObserved  bool
	winJitterTick   uint32
	unackedRxSegs   int
	needAck         bool
	lastRxDataTime  time.Time
}

// NewTCB allocates a TCB with cryptographically random ISN, IPv4 ID seed,
// monotonic millisecond TSval base, and deterministic non-zero 20-bit IPv6 FlowLabel.
func NewTCB(key FlowKey, opts TCBOptions) *TCB {
	key = NewFlowKey(key.Local, key.Remote)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	mtu := opts.IfaceMTU
	if mtu <= 0 {
		mtu = DefaultIfaceMTU
	}
	var localMSS int
	if key.IsIPv6() {
		localMSS = mtu - 60 // 40B IPv6 + 20B TCP
	} else {
		localMSS = mtu - 40 // 20B IPv4 + 20B TCP
	}
	if localMSS < MinMSS {
		localMSS = MinMSS
	}
	if localMSS > 65535 {
		localMSS = 65535
	}

	var rnd [10]byte
	_, _ = rand.Read(rnd[:])
	isn := binary.BigEndian.Uint32(rnd[0:4])
	tsBase := binary.BigEndian.Uint32(rnd[4:8])
	ipv4ID := binary.BigEndian.Uint16(rnd[8:10])

	return &TCB{
		key:      key,
		state:    StateClosed,
		now:      nowFn,
		isn:      isn,
		sndNxt:   isn,
		tsStart:  nowFn(),
		tsBase:   tsBase,
		ipv4ID:   ipv4ID,
		ipv6Flow: DeriveIPv6FlowLabel(key),
		localMSS: uint16(localMSS),
		wscale:   LinuxWScale,
	}
}

// NewStatelessEstablishedTCB initializes a Shadow TCB directly in ESTABLISHED state
// (zero-SYN survival mode) with CSPRNG initial seq/ack, Linux-accurate TCP options
// (NOP, NOP, Timestamps), TTL=64/HopLimit=64, DF=1, DSCP=0, non-zero 20-bit IPv6
// FlowLabel, and the 6 MiB autotuned receive window.
func NewStatelessEstablishedTCB(key FlowKey, opts TCBOptions) *TCB {
	t := NewTCB(key, opts)

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	initAck := binary.BigEndian.Uint32(rnd[0:4])
	initPeerTS := binary.BigEndian.Uint32(rnd[4:8])
	if initPeerTS == 0 {
		initPeerTS = 1
	}

	t.state = StateEstablished
	t.rcvNxt = initAck
	t.dataModeStartSeq = initAck
	t.hasDataStart = true
	// Populate a realistic non-zero TSEcr on the initial outbound PSH+ACK while keeping
	// hasPeerTS=false so the first inbound server packet locks onto the server's real TSVal.
	t.peerTSVal = initPeerTS
	t.hasPeerTS = false
	return t
}

// NewStatelessEstablishedServerTCB initializes a Kharej-side Shadow TCB directly in
// ESTABLISHED state aligned with an authenticated client's first stateless PSH+ACK.
// Server sndNxt starts at firstSeg.Ack (the client's expected rcvNxt) and rcvNxt /
// dataModeStartSeq start at firstSeg.Seq + initConsumedLen so seq/ack progression
// remains strictly monotonic and RFC-consistent across both directions.
func NewStatelessEstablishedServerTCB(key FlowKey, firstSeg Segment, initConsumedLen uint32, opts TCBOptions) *TCB {
	t := NewTCB(key, opts)

	t.state = StateEstablished
	t.isn = firstSeg.Ack
	t.sndNxt = firstSeg.Ack
	t.rcvNxt = firstSeg.Seq + initConsumedLen
	t.dataModeStartSeq = t.rcvNxt
	t.hasDataStart = true
	t.rxDataObserved = true

	if firstSeg.HasTS {
		t.peerTSVal = firstSeg.TSVal
		t.hasPeerTS = true
		if firstSeg.TSEcr != 0 {
			// Anchor server TSVal slightly ahead of the client's echoed TSEcr.
			t.tsBase = firstSeg.TSEcr + 10
		}
	}
	return t
}

// Key returns the canonical 4-tuple FlowKey.
func (t *TCB) Key() FlowKey {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.key
}

// State returns the current TCP state.
func (t *TCB) State() State {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state
}

// SndNxt returns the next outbound sequence number.
func (t *TCB) SndNxt() uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sndNxt
}

// RcvNxt returns the next expected inbound sequence number.
func (t *TCB) RcvNxt() uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.rcvNxt
}

// LocalMSS returns the advertised local MSS option value.
func (t *TCB) LocalMSS() uint16 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.localMSS
}

// EffectivePayloadMSS returns the maximum TCP payload bytes per segment after
// accounting for the peer's advertised MSS and the 12-byte Timestamps option.
func (t *TCB) EffectivePayloadMSS() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.effectivePayloadMSSLocked()
}

func (t *TCB) effectivePayloadMSSLocked() int {
	mss := int(t.localMSS)
	if t.peerMSS > 0 && int(t.peerMSS) < mss {
		mss = int(t.peerMSS)
	}
	eff := mss - DataOptionsLen
	if eff < MinMSS-DataOptionsLen {
		eff = MinMSS - DataOptionsLen
	}
	return eff
}

// SetRxQueueBytes hints current receive queue occupancy to reflect realistic window movement.
func (t *TCB) SetRxQueueBytes(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n < 0 {
		n = 0
	}
	t.rxQueueBytes = n
}

func (t *TCB) nextTSValLocked() uint32 {
	elapsed := t.now().Sub(t.tsStart)
	if elapsed < 0 {
		elapsed = 0
	}
	val := t.tsBase + uint32(elapsed/time.Millisecond)
	if t.lastTSVal != 0 && SeqBefore(val, t.lastTSVal) {
		val = t.lastTSVal
	}
	t.lastTSVal = val
	return val
}

func (t *TCB) nextIPv4IDLocked() uint16 {
	id := t.ipv4ID
	t.ipv4ID++
	return id
}

func (t *TCB) currentWindowLocked(isSyn bool) uint16 {
	if isSyn {
		// RFC 7323: Window field in SYN / SYN-ACK is unscaled.
		return LinuxInitWindow
	}
	// Realistic Linux scaled receive window: starts at ~64 KiB on the initial 3-way
	// handshake ACK and autotunes up to Ubuntu's default 6 MiB tcp_rmem ceiling once
	// payload traffic or Data Mode begins so high-BDP KCP bursts stay inside the
	// advertised TCP receive window on stateful middleboxes/firewalls.
	t.winJitterTick++
	winBase := LinuxScaledWinBase
	if t.hasDataStart || t.rxDataObserved {
		winBase = LinuxAutotuneScaledWinBase
	}
	baseBytes := int(winBase) << t.wscale
	avail := baseBytes - t.rxQueueBytes
	if avail < 8192 {
		avail = 8192
	}
	scaled := uint16(avail >> t.wscale)
	// Add gentle ±2 scaled-unit breathing matching Linux autotuning/sk_rmem fluctuation.
	delta := uint16(t.winJitterTick & 0x3)
	if scaled+delta <= 65534 {
		scaled += delta
	}
	if scaled == 0 {
		scaled = 1
	}
	return scaled
}

func (t *TCB) newBaseSegmentLocked(isSyn bool) Segment {
	tsVal := t.nextTSValLocked()
	var tsEcr uint32
	if !isSyn || t.hasPeerTS {
		tsEcr = t.peerTSVal
	}
	seg := Segment{
		Local:      t.key.Local,
		Remote:     t.key.Remote,
		IPv4TTL:    LinuxTTL,
		IPv4DF:     true,
		IPv4TOS:    LinuxTOS,
		IPv6HopLim: LinuxHopLimit,
		IPv6TC:     LinuxTrafficClass,
		IPv6Flow:   t.ipv6Flow,
		Window:     t.currentWindowLocked(isSyn),
		HasTS:      true,
		TSVal:      tsVal,
		TSEcr:      tsEcr,
	}
	if !t.key.IsIPv6() {
		seg.IPv4ID = t.nextIPv4IDLocked()
	}
	if isSyn {
		seg.MSS = t.localMSS
		seg.WScale = t.wscale
		seg.SACKOK = true
	}
	return seg
}

// BuildSYN transitions CLOSED -> SYN_SENT and constructs the initial Linux SYN segment.
func (t *TCB) BuildSYN() Segment {
	t.mu.Lock()
	defer t.mu.Unlock()

	seg := t.newBaseSegmentLocked(true)
	seg.TSEcr = 0 // RFC 7323: TSecr MUST be 0 on initial SYN.
	seg.Flags = TCPFlags{SYN: true}
	seg.Seq = t.isn
	seg.Ack = 0

	t.sndNxt = t.isn + 1
	t.state = StateSynSent
	return seg
}

// RebuildSYN constructs a retransmitted SYN segment with a fresh TSVal and same ISN.
func (t *TCB) RebuildSYN() Segment {
	t.mu.Lock()
	defer t.mu.Unlock()

	seg := t.newBaseSegmentLocked(true)
	seg.TSEcr = 0
	seg.Flags = TCPFlags{SYN: true}
	seg.Seq = t.isn
	seg.Ack = 0
	return seg
}

// AcceptSYN processes an incoming SYN on the passive (Kharej) side, transitions
// CLOSED -> SYN_RECEIVED, and returns the matching SYN+ACK segment.
func (t *TCB) AcceptSYN(syn Segment) (Segment, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !syn.Flags.SYN || syn.Flags.ACK || syn.Flags.RST {
		return Segment{}, errors.New("tcpstate: expected pure SYN segment")
	}
	if syn.HasTS {
		t.peerTSVal = syn.TSVal
		t.hasPeerTS = true
	}
	if syn.MSS >= MinMSS {
		t.peerMSS = syn.MSS
	}
	t.rcvNxt = syn.Seq + 1
	t.sndNxt = t.isn + 1
	t.state = StateSynReceived

	seg := t.newBaseSegmentLocked(true)
	seg.Flags = TCPFlags{SYN: true, ACK: true}
	seg.Seq = t.isn
	seg.Ack = t.rcvNxt
	return seg, nil
}

// RebuildSYNACK constructs a retransmitted SYN+ACK segment with fresh TSVal and same ISN.
func (t *TCB) RebuildSYNACK() Segment {
	t.mu.Lock()
	defer t.mu.Unlock()

	seg := t.newBaseSegmentLocked(true)
	seg.Flags = TCPFlags{SYN: true, ACK: true}
	seg.Seq = t.isn
	seg.Ack = t.rcvNxt
	return seg
}

// HandleSYNACK processes an incoming SYN+ACK on the active (Iran) side, transitions
// SYN_SENT -> ESTABLISHED, and returns the pure ACK completing the 3-way handshake.
func (t *TCB) HandleSYNACK(synAck Segment) (Segment, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.state != StateSynSent {
		return Segment{}, fmt.Errorf("tcpstate: unexpected SYN+ACK in state %s", t.state)
	}
	if !synAck.Flags.SYN || !synAck.Flags.ACK || synAck.Flags.RST {
		return Segment{}, errors.New("tcpstate: expected SYN+ACK segment")
	}
	if synAck.Ack != t.sndNxt {
		return Segment{}, fmt.Errorf("tcpstate: SYN+ACK ack=%d does not match sndNxt=%d", synAck.Ack, t.sndNxt)
	}
	if synAck.HasTS {
		t.peerTSVal = synAck.TSVal
		t.hasPeerTS = true
	}
	if synAck.MSS >= MinMSS {
		t.peerMSS = synAck.MSS
	}
	t.rcvNxt = synAck.Seq + 1
	t.state = StateEstablished

	seg := t.newBaseSegmentLocked(false)
	seg.Flags = TCPFlags{ACK: true}
	seg.Seq = t.sndNxt
	seg.Ack = t.rcvNxt
	return seg, nil
}

// HandleHandshakeACK processes the client's final ACK in SYN_RECEIVED -> ESTABLISHED.
func (t *TCB) HandleHandshakeACK(ack Segment) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.state != StateSynReceived {
		return fmt.Errorf("tcpstate: unexpected handshake ACK in state %s", t.state)
	}
	if !ack.Flags.ACK || ack.Flags.SYN || ack.Flags.RST {
		return errors.New("tcpstate: expected ACK segment")
	}
	if ack.Ack != t.sndNxt {
		return fmt.Errorf("tcpstate: handshake ACK ack=%d does not match sndNxt=%d", ack.Ack, t.sndNxt)
	}
	if ack.HasTS {
		t.peerTSVal = ack.TSVal
		t.hasPeerTS = true
	}
	t.state = StateEstablished
	return nil
}

// UpdatePeerTimestamp records the peer's latest TSVal if present.
func (t *TCB) UpdatePeerTimestamp(seg Segment) {
	if !seg.HasTS {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.hasPeerTS || SeqAfterOrEqual(seg.TSVal, t.peerTSVal) {
		t.peerTSVal = seg.TSVal
		t.hasPeerTS = true
	}
}

// BuildDataSegment constructs an outbound ACK (or PSH+ACK) segment carrying payload,
// advancing sndNxt by len(payload) and clearing any pending delayed ACK.
func (t *TCB) BuildDataSegment(payload []byte, psh bool) Segment {
	t.mu.Lock()
	defer t.mu.Unlock()

	seg := t.newBaseSegmentLocked(false)
	seg.Flags = TCPFlags{ACK: true, PSH: psh}
	seg.Seq = t.sndNxt
	seg.Ack = t.rcvNxt
	if len(payload) > 0 {
		seg.Payload = make([]byte, len(payload))
		copy(seg.Payload, payload)
		t.sndNxt += uint32(len(payload))
	}
	t.unackedRxSegs = 0
	t.needAck = false
	return seg
}

// BuildRetransmitSegment reconstructs a previously sent segment at an explicit seq
// with fresh TSVal, TSEcr, Ack, Window, and IPv4ID (does not advance sndNxt).
func (t *TCB) BuildRetransmitSegment(seq uint32, payload []byte, psh bool) Segment {
	t.mu.Lock()
	defer t.mu.Unlock()

	seg := t.newBaseSegmentLocked(false)
	seg.Flags = TCPFlags{ACK: true, PSH: psh}
	seg.Seq = seq
	seg.Ack = t.rcvNxt
	if len(payload) > 0 {
		seg.Payload = make([]byte, len(payload))
		copy(seg.Payload, payload)
	}
	t.unackedRxSegs = 0
	t.needAck = false
	return seg
}

// BuildPureACK builds a zero-payload ACK segment acknowledging rcvNxt and clears
// the delayed-ACK counters.
func (t *TCB) BuildPureACK() Segment {
	t.mu.Lock()
	defer t.mu.Unlock()

	seg := t.newBaseSegmentLocked(false)
	seg.Flags = TCPFlags{ACK: true}
	seg.Seq = t.sndNxt
	seg.Ack = t.rcvNxt
	t.unackedRxSegs = 0
	t.needAck = false
	return seg
}

// BuildFIN transitions ESTABLISHED->FIN_WAIT_1 (or CLOSE_WAIT->CLOSED), advances
// sndNxt by 1 for the FIN flag, and constructs a graceful FIN+ACK segment.
func (t *TCB) BuildFIN() Segment {
	t.mu.Lock()
	defer t.mu.Unlock()

	seg := t.newBaseSegmentLocked(false)
	seg.Flags = TCPFlags{FIN: true, ACK: true}
	seg.Seq = t.sndNxt
	seg.Ack = t.rcvNxt
	t.sndNxt++

	switch t.state {
	case StateEstablished, StateSynReceived:
		t.state = StateFinWait1
	case StateCloseWait:
		t.state = StateClosed
	}
	t.unackedRxSegs = 0
	t.needAck = false
	return seg
}

// AdvanceRcvNxtInOrder advances rcvNxt explicitly (used by HandshakeConn's in-order reassembler).
func (t *TCB) AdvanceRcvNxtInOrder(n uint32) (shouldAckNow bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.rcvNxt += n
	if n > 0 {
		t.rxDataObserved = true
		t.unackedRxSegs++
		t.needAck = true
		t.lastRxDataTime = t.now()
		return t.unackedRxSegs >= DelayedAckSegments
	}
	return false
}

// OnPeerFIN handles an incoming FIN in-order, advancing rcvNxt by 1 and updating state.
func (t *TCB) OnPeerFIN() {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.rcvNxt++
	switch t.state {
	case StateEstablished:
		t.state = StateCloseWait
	case StateFinWait1:
		t.state = StateClosed
	}
}

// OnDataModeSegment updates TCB receive tracking in zero-HoL Datagram Data Mode.
// Because KCP tolerates lost/out-of-order packets, rcvNxt tracks the highest
// plausible forward sequence watermark so outbound ACKs advance naturally
// without stalling on a lost packet.
//
// Returns (shouldAckNow, isOldRetransmit).
func (t *TCB) OnDataModeSegment(seg Segment) (shouldAckNow bool, isOldRetransmit bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if seg.HasTS && (!t.hasPeerTS || SeqAfterOrEqual(seg.TSVal, t.peerTSVal)) {
		t.peerTSVal = seg.TSVal
		t.hasPeerTS = true
	}

	if seg.Flags.FIN {
		end := seg.Seq + uint32(len(seg.Payload)) + 1
		if SeqAfter(end, t.rcvNxt) {
			t.rcvNxt = end
		}
		switch t.state {
		case StateEstablished:
			t.state = StateCloseWait
		case StateFinWait1:
			t.state = StateClosed
		}
		return true, false
	}

	if len(seg.Payload) == 0 {
		return false, false
	}

	segEnd := seg.Seq + uint32(len(seg.Payload))
	// Check if this segment is a pre-Data-Mode handshake retransmission whose final ACK was lost.
	// Reordered Data Mode segments (segEnd > dataModeStartSeq) MUST still be passed to the
	// zero-HoL AEAD deframer even if segEnd <= rcvNxt!
	if t.hasDataStart && SeqBeforeOrEqual(segEnd, t.dataModeStartSeq) {
		return true, true
	}

	if SeqBeforeOrEqual(segEnd, t.rcvNxt) {
		// Reordered Data Mode segment arriving after a later segment: still valid for zero-HoL deframing!
		t.unackedRxSegs++
		t.needAck = true
		t.lastRxDataTime = t.now()
		return t.unackedRxSegs >= DataModeAckSegments, false
	}

	// Guard against wildly out-of-window bogus sequence numbers (> 256 MiB ahead).
	if int32(segEnd-t.rcvNxt) > (1 << 28) {
		return false, false
	}

	t.rcvNxt = segEnd
	t.unackedRxSegs++
	t.needAck = true
	t.lastRxDataTime = t.now()
	return t.unackedRxSegs >= DataModeAckSegments, false
}

// NeedAck reports whether there is an unacknowledged received data segment.
func (t *TCB) NeedAck() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.needAck
}

// EstimateRTT computes a live RTT sample from a peer segment's RFC 7323 TSecr timestamp.
func (t *TCB) EstimateRTT(seg Segment) (time.Duration, bool) {
	if !seg.HasTS || seg.TSEcr == 0 {
		return 0, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lastTSVal == 0 {
		return 0, false
	}
	nowTS := t.nextTSValLocked()
	diff := int32(nowTS - seg.TSEcr)
	if diff < 0 || diff > 60000 {
		return 0, false
	}
	return time.Duration(diff) * time.Millisecond, true
}

// ShouldDelayedAck reports whether the 40ms delayed-ACK timer has expired.
func (t *TCB) ShouldDelayedAck(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.needAck {
		return false
	}
	return now.Sub(t.lastRxDataTime) >= DelayedAckTimeout
}

// Snapshot returns an immutable copy of the TCB state for atomic handoff.
func (t *TCB) Snapshot() StateSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()

	return StateSnapshot{
		Key:       t.key,
		State:     t.state,
		SndNxt:    t.sndNxt,
		RcvNxt:    t.rcvNxt,
		TSVal:     t.lastTSVal,
		TSEcr:     t.peerTSVal,
		PeerTSVal: t.peerTSVal,
		HasPeerTS: t.hasPeerTS,
		IPv4ID:    t.ipv4ID,
		IPv6Flow:  t.ipv6Flow,
		LocalMSS:  t.localMSS,
		PeerMSS:   t.peerMSS,
		WScale:    t.wscale,
		TSBase:    t.tsBase,
		TSStart:   t.tsStart,
	}
}

// NewTCBFromSnapshot reconstructs a TCB directly from a StateSnapshot (for Data Mode).
func NewTCBFromSnapshot(s StateSnapshot, nowFn func() time.Time) *TCB {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &TCB{
		key:              NewFlowKey(s.Key.Local, s.Key.Remote),
		state:            s.State,
		now:              nowFn,
		sndNxt:           s.SndNxt,
		rcvNxt:           s.RcvNxt,
		dataModeStartSeq: s.RcvNxt,
		hasDataStart:     true,
		tsStart:          s.TSStart,
		tsBase:           s.TSBase,
		lastTSVal:        s.TSVal,
		peerTSVal:        s.PeerTSVal,
		hasPeerTS:        s.HasPeerTS,
		ipv4ID:           s.IPv4ID,
		ipv6Flow:         s.IPv6Flow,
		localMSS:         s.LocalMSS,
		peerMSS:          s.PeerMSS,
		wscale:           s.WScale,
	}
}
