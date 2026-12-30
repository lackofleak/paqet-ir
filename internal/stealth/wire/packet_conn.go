package wire

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/desync"
	"paqet/internal/stealth/record"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
)

const (
	defaultRxQueueLen              = 2048
	defaultDgramRxQueueLen         = 1024
	defaultHandshakeTimeout        = 15 * time.Second
	defaultAutoTLSHandshakeTimeout = 4500 * time.Millisecond
	defaultStatelessRetryInterval  = 120 * time.Millisecond
	defaultMaxPendingFlows         = 256
	defaultMaxActiveFlows          = 1024
	defaultServerFlowIdleTimeout   = 60 * time.Minute
	defaultDelayedAckInterval      = 20 * time.Millisecond
)

var (
	ErrNoActiveFlow       = errors.New("wire: no established stealth flow for destination")
	ErrConnClosed         = errors.New("wire: stealth PacketConn closed")
	ErrSynHandshakeFailed = errors.New("wire: shadow TCP SYN handshake failed")
)

// TransportFactory creates a fresh RawTransport bound to a new ephemeral local port.
type TransportFactory func() (RawTransport, error)

// WireStats exposes real-time wire-layer efficiency, camouflage, and bypass telemetry.
type WireStats struct {
	TxWireBytes      uint64
	PacedPackets     uint64
	UDPBypassPackets uint64
	CoalescedRecords uint64
	BatchedSendCalls uint64
	BatchedSegments  uint64
}

// ClientConnOptions configures a role="iran" StealthPacketConn session.
type ClientConnOptions struct {
	RemoteAddr              netip.AddrPort
	IfaceMTU                int
	BaseMTUIPv4             int    // Safe base KCP payload MTU for IPv4 (default 1320)
	BaseMTUIPv6             int    // Safe base KCP payload MTU for IPv6 (default 1200)
	StealthMode             string // "tls13_real" (default), "stateless_psk", or "auto"
	Profile                 string // Transport profile ("rescue" disables coalescing)
	TLS                     tls13.ClientOptions
	HandshakeOpts           tcpstate.HandshakeConnOptions
	HandshakeTimeout        time.Duration
	AutoTLSHandshakeTimeout time.Duration // Bounded TLS 1.3 timeout in "auto" mode (default 4.5s)
	StatelessRetryInterval  time.Duration // Initial retransmit interval for 0-RTT init packet (default 120ms)
	InitialPadPackets       int
	PadMinBytes             int
	PadMaxBytes             int
	RecordCoalesce          string // "auto" (default) or "off"
	CoalesceMaxSegments     int    // 2..4 (default 3)
	ControlPadMaxBytes      int    // Randomized padding ceiling for small (<256B) packets (0 disables)
	Pacing                  PacerOptions
	PLPMTUD                 PLPMTUDOptions
	Desync                  desync.Config
}

// ServerConnOptions configures a role="kharej" StealthPacketConn listener.
type ServerConnOptions struct {
	IfaceMTU              int
	BaseMTUIPv4           int    // Safe base KCP payload MTU for IPv4 (default 1320)
	BaseMTUIPv6           int    // Safe base KCP payload MTU for IPv6 (default 1200)
	StealthMode           string // "tls13_real" (default), "stateless_psk", or "auto"
	Profile               string // Transport profile ("rescue" disables coalescing)
	TLS                   tls13.ServerOptions
	HandshakeOpts         tcpstate.HandshakeConnOptions
	HandshakeTimeout      time.Duration
	MaxPendingFlows       int
	MaxActiveFlows        int           // Maximum concurrent active flows on Kharej (default 1024)
	ServerFlowIdleTimeout time.Duration // Idle eviction timeout for zombie Kharej flows (default 60m)
	InitialPadPackets     int
	PadMinBytes           int
	PadMaxBytes           int
	RecordCoalesce        string // "auto" (default) or "off"
	CoalesceMaxSegments   int    // 2..4 (default 3)
	ControlPadMaxBytes    int    // Randomized padding ceiling for small (<256B) packets (0 disables)
	Pacing                PacerOptions
	PLPMTUD               PLPMTUDOptions
	Desync                desync.Config
}

type rxPacket struct {
	data []byte
	addr *net.UDPAddr
}

type dgramRxPacket struct {
	data   []byte
	remote netip.AddrPort
}

type dataFlow struct {
	key         tcpstate.FlowKey
	stealthMode string
	cipher      string
	txMu        sync.Mutex // Serializes framer.Seal + tcb.BuildDataSegment + transport.Send
	tcb         *tcpstate.TCB
	framer      *record.Framer
	deframer    *record.Deframer
	pacer       *Pacer
	plpmtud     *PLPMTUD
	sealBuf       []byte        // Reusable TX record buffer guarded by txMu (0 alloc SealInto)
	batchSealBufs [][]byte      // Distinct per-record TX buffers for WriteBatchTo (prevents aliasing before SendBatch!)
	lossRateBits      atomic.Uint64 // IEEE-754 float64 rolling loss rate reported by irproto for coalescing safety guard
	lossObserved      atomic.Bool   // True once at least one ACK-confirmed loss sample has been observed
	coalesceLockedOut atomic.Bool   // Hysteresis latch: once loss >= 1%, require loss < 0.4% before re-enabling coalescing
	createdNs    int64         // UnixNano when flow was created
	lastRxNs    atomic.Int64 // UnixNano of most recent AEAD-authenticated RX record (including KCP ACKs)
	hasDataRx   atomic.Bool  // True once at least one non-cover KCP datagram has been authenticated
	ackPending  atomic.Bool  // True when handleDataSegment requested an async pure ACK
	closed      atomic.Bool
	readyOnce   sync.Once
	readyCh     chan struct{}

	// Client-side ephemeral stateless_psk X25519 PFS handshake state (cleared once confirm verifies).
	awaitingConfirm     atomic.Bool
	statelessPriv       *ecdh.PrivateKey
	statelessPSK        []byte
	statelessConfirmEnd uint32
	hasConfirmEnd       bool

	// Server-side stateless_psk confirm record retained to service lost server-confirm retries.
	statelessConfirmSeq     uint32
	statelessConfirmPayload []byte

	// Bidirectional blackout custom_flags mirroring for authenticated stateless_psk flows
	// initiated with non-standard flags (e.g., pure ACK, FPA, PA+ECE).
	hasCustomReplyFlags bool
	customReplyFlags    tcpstate.TCPFlags
}

func (f *dataFlow) lastActivityNs() int64 {
	if rx := f.lastRxNs.Load(); rx != 0 {
		return rx
	}
	return f.createdNs
}

func (f *dataFlow) markReady() {
	if f.readyCh == nil {
		return
	}
	f.readyOnce.Do(func() {
		close(f.readyCh)
	})
}

// StealthPacketConn implements net.PacketConn over RawTransport, coordinating:
//   - Phase A: Shadow TCP 3-way handshake + real TLS 1.3 handshake (uTLS / crypto/tls.Server + decoy fallback)
//     OR hardened zero-SYN 0-RTT stateless_psk establishment, and dual-mode demux in "auto" mode.
//   - Phase B: Atomic handoff into zero-HoL, GRO-safe sequence-bound AEAD Data Mode feeding kcp-go.
type StealthPacketConn struct {
	transport RawTransport
	isServer  bool
	localAddr netip.AddrPort

	serverOpts           ServerConnOptions
	serverMode           string
	activeStealthMode    string
	activeDesyncStrategy string
	desyncStrategy       desync.Strategy
	dataDesync           desync.Strategy // nil unless desyncStrategy.AffectsData() (zero Data Mode overhead)
	profile              string
	initPad           int
	padMin            int
	padMax            int
	recordCoalesce    string
	coalesceMaxSegs   int
	controlPadMax     int
	ifaceMTU          int
	baseMTUIPv4       int
	baseMTUIPv6       int
	pacingOpts        PacerOptions
	plpmtudOpts       PLPMTUDOptions

	mu            sync.RWMutex
	handshakes    map[tcpstate.FlowKey]*tcpstate.HandshakeConn
	flows         map[tcpstate.FlowKey]*dataFlow
	flowsByRemote map[netip.AddrPort]*dataFlow
	lastFlowMode  string
	lastCipher    string

	dgramHandlerMu sync.RWMutex
	dgramHandler   func(remote netip.AddrPort, payload []byte)
	mtuHandler     func(remote netip.AddrPort, newPayloadMTU int)

	txWireBytes        atomic.Uint64
	closedPacedPackets atomic.Uint64
	udpBypassTxPackets atomic.Uint64
	udpBypassRxPackets atomic.Uint64
	coalescedRecords   atomic.Uint64
	batchedSendCalls   atomic.Uint64
	batchedSegments    atomic.Uint64

	rxCh      chan rxPacket
	dgramRxCh chan dgramRxPacket
	ackWakeCh chan struct{}

	dlMu          sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	dlCh          chan struct{}

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func normalizeCoalesceSettings(mode string, maxSegs int) (string, int) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = irconfig.RecordCoalesceAuto
	}
	if m != irconfig.RecordCoalesceAuto && m != irconfig.RecordCoalesceOff {
		m = irconfig.RecordCoalesceOff
	}
	if maxSegs <= 0 {
		maxSegs = irconfig.DefaultCoalesceMaxSegments
	}
	if maxSegs < 2 {
		maxSegs = 2
	}
	if maxSegs > 4 {
		maxSegs = 4
	}
	return m, maxSegs
}

func normalizeStealthMode(mode string) (string, error) {
	m := strings.TrimSpace(mode)
	if m == "" {
		return irconfig.StealthModeTLS13Real, nil
	}
	switch m {
	case irconfig.StealthModeTLS13Real, irconfig.StealthModeStatelessPSK, irconfig.StealthModeAuto:
		return m, nil
	default:
		return "", fmt.Errorf("wire: unsupported stealth mode %q", mode)
	}
}

func resolveConcreteDesync(cfg desync.Config) (desync.Strategy, string, error) {
	name := strings.ToLower(strings.TrimSpace(cfg.Strategy))
	if name == "" || name == desync.StrategyNone || name == desync.StrategyAuto {
		st, _ := desync.New(desync.Config{Strategy: desync.StrategyNone})
		return st, desync.StrategyNone, nil
	}
	st, err := desync.New(cfg)
	if err != nil {
		return nil, "", err
	}
	return st, st.Name(), nil
}

// DialAutoStealthPacketConn dials an Iran-side StealthPacketConn using newTransport to open
// a fresh ephemeral-port RawTransport per attempt:
//   - "tls13_real": single Shadow TCP + uTLS 1.3 handshake (or desync cascade if Desync.Strategy == "auto").
//   - "stateless_psk": single zero-SYN 0-RTT stateless_psk session (or custom_flags fallback if Desync.Strategy == "auto").
//   - "auto" + Desync.Strategy != "auto": attempts tls13_real first with a bounded handshake timeout (default 4.5s),
//     falling back to stateless_psk on timeout/reset.
//   - "auto" + Desync.Strategy == "auto" (Auto-Puncher): cascades fast through:
//     1. tls13_real (none)
//     2. tls13_real + split_disorder  (skipped if SYN itself failed)
//     3. tls13_real + ttl_poison      (skipped if SYN itself failed)
//     4. stateless_psk (none)
//     5. stateless_psk + custom_flags
func DialAutoStealthPacketConn(ctx context.Context, newTransport TransportFactory, opts ClientConnOptions) (*StealthPacketConn, error) {
	if newTransport == nil {
		return nil, errors.New("wire: nil TransportFactory")
	}
	mode, err := normalizeStealthMode(opts.StealthMode)
	if err != nil {
		return nil, err
	}
	desyncMode := strings.ToLower(strings.TrimSpace(opts.Desync.Strategy))
	if desyncMode == "" {
		desyncMode = desync.StrategyNone
	}

	// Single-attempt path when neither stealth mode nor desync strategy is "auto".
	if mode != irconfig.StealthModeAuto && desyncMode != desync.StrategyAuto {
		tr, err := newTransport()
		if err != nil {
			return nil, err
		}
		singleOpts := opts
		singleOpts.StealthMode = mode
		conn, err := DialStealthPacketConn(ctx, tr, singleOpts)
		if err != nil {
			_ = tr.Close()
			return nil, err
		}
		return conn, nil
	}

	type punchStep struct {
		mode     string
		strategy string
	}

	var steps []punchStep
	if desyncMode == desync.StrategyAuto {
		switch mode {
		case irconfig.StealthModeAuto:
			steps = []punchStep{
				{mode: irconfig.StealthModeTLS13Real, strategy: desync.StrategyNone},
				{mode: irconfig.StealthModeTLS13Real, strategy: desync.StrategySplitDisorder},
				{mode: irconfig.StealthModeTLS13Real, strategy: desync.StrategyTTLPoison},
				{mode: irconfig.StealthModeStatelessPSK, strategy: desync.StrategyNone},
				{mode: irconfig.StealthModeStatelessPSK, strategy: desync.StrategyCustomFlags},
			}
		case irconfig.StealthModeTLS13Real:
			steps = []punchStep{
				{mode: irconfig.StealthModeTLS13Real, strategy: desync.StrategyNone},
				{mode: irconfig.StealthModeTLS13Real, strategy: desync.StrategySplitDisorder},
				{mode: irconfig.StealthModeTLS13Real, strategy: desync.StrategyTTLPoison},
			}
		case irconfig.StealthModeStatelessPSK:
			steps = []punchStep{
				{mode: irconfig.StealthModeStatelessPSK, strategy: desync.StrategyNone},
				{mode: irconfig.StealthModeStatelessPSK, strategy: desync.StrategyCustomFlags},
			}
		}
	} else {
		// mode == "auto" with explicit fixed desync strategy: preserve Phase 1-3 2-step cascade.
		steps = []punchStep{
			{mode: irconfig.StealthModeTLS13Real, strategy: desyncMode},
			{mode: irconfig.StealthModeStatelessPSK, strategy: desyncMode},
		}
	}

	stepTO := opts.AutoTLSHandshakeTimeout
	if stepTO <= 0 {
		stepTO = defaultAutoTLSHandshakeTimeout
	}
	if opts.HandshakeTimeout > 0 && opts.HandshakeTimeout < stepTO {
		stepTO = opts.HandshakeTimeout
	}

	var (
		lastErr   error
		synFailed bool
	)
	for i, step := range steps {
		// Fast-path: if Step 1's Shadow TCP SYN itself timed out (100% SYN-drop),
		// ClientHello-only strategies (split_disorder, ttl_poison) cannot succeed; jump straight to stateless_psk.
		if synFailed && step.mode == irconfig.StealthModeTLS13Real {
			continue
		}
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}

		tr, err := newTransport()
		if err != nil {
			if lastErr != nil {
				return nil, fmt.Errorf("wire: open cascade transport (%s/%s) after %v: %w", step.mode, step.strategy, lastErr, err)
			}
			return nil, err
		}

		isLast := i == len(steps)-1
		stepCtx := ctx
		var stepCancel context.CancelFunc
		stepOpts := opts
		stepOpts.StealthMode = step.mode
		stepOpts.Desync.Strategy = step.strategy
		if !isLast {
			stepCtx, stepCancel = context.WithTimeout(ctx, stepTO)
			stepOpts.HandshakeTimeout = stepTO
		}

		conn, dialErr := DialStealthPacketConn(stepCtx, tr, stepOpts)
		stepCtxErr := stepCtx.Err()
		if stepCancel != nil {
			stepCancel()
		}
		if dialErr == nil {
			return conn, nil
		}
		_ = tr.Close()
		lastErr = dialErr

		// Do not cascade if parent caller cancelled or failure is a local config/PSK error.
		if ctx.Err() != nil || !shouldFallbackToStateless(dialErr, stepCtxErr) {
			return nil, dialErr
		}
		if errors.Is(dialErr, ErrSynHandshakeFailed) {
			synFailed = true
		}
	}

	return nil, fmt.Errorf("wire: auto-puncher cascade exhausted: %w", lastErr)
}

func shouldFallbackToStateless(dialErr, tlsCtxErr error) bool {
	if dialErr == nil {
		return false
	}
	if errors.Is(dialErr, tls13.ErrInvalidPSK) {
		return false
	}
	if errors.Is(tlsCtxErr, context.DeadlineExceeded) ||
		errors.Is(dialErr, context.DeadlineExceeded) ||
		errors.Is(dialErr, os.ErrDeadlineExceeded) ||
		errors.Is(dialErr, tcpstate.ErrReset) ||
		errors.Is(dialErr, io.EOF) ||
		errors.Is(dialErr, io.ErrUnexpectedEOF) {
		return true
	}
	msg := dialErr.Error()
	return strings.Contains(msg, "retransmit limit exceeded") ||
		strings.Contains(msg, "timeout") ||
		strings.Contains(msg, "deadline exceeded")
}

// DialStealthPacketConn performs the Iran-side handshake according to opts.StealthMode
// ("tls13_real" default, or "stateless_psk") and transitions into zero-HoL Data Mode.
func DialStealthPacketConn(ctx context.Context, transport RawTransport, opts ClientConnOptions) (*StealthPacketConn, error) {
	if transport == nil {
		return nil, errors.New("wire: nil RawTransport")
	}
	mode, err := normalizeStealthMode(opts.StealthMode)
	if err != nil {
		return nil, err
	}
	if mode == irconfig.StealthModeStatelessPSK {
		return dialStatelessPacketConn(ctx, transport, opts)
	}

	localAP := transport.LocalAddr()
	if !localAP.IsValid() {
		return nil, errors.New("wire: RawTransport returned invalid LocalAddr")
	}
	remAP := netip.AddrPortFrom(opts.RemoteAddr.Addr().Unmap(), opts.RemoteAddr.Port())
	if !remAP.IsValid() {
		return nil, errors.New("wire: invalid RemoteAddr")
	}
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = defaultHandshakeTimeout
	}
	desyncCfg := opts.Desync
	if desyncCfg.TargetSNI == "" && opts.TLS.SNI != "" {
		desyncCfg.TargetSNI = opts.TLS.SNI
	}
	desyncStrat, desyncName, err := resolveConcreteDesync(desyncCfg)
	if err != nil {
		return nil, err
	}
	var dataDesync desync.Strategy
	if desyncStrat != nil && desyncStrat.AffectsData() {
		dataDesync = desyncStrat
	}

	coalesceMode, coalesceMax := normalizeCoalesceSettings(opts.RecordCoalesce, opts.CoalesceMaxSegments)
	connCtx, cancel := context.WithCancel(context.Background())
	c := &StealthPacketConn{
		transport:            transport,
		isServer:             false,
		localAddr:            netip.AddrPortFrom(localAP.Addr().Unmap(), localAP.Port()),
		activeStealthMode:    irconfig.StealthModeTLS13Real,
		activeDesyncStrategy: desyncName,
		desyncStrategy:       desyncStrat,
		dataDesync:           dataDesync,
		profile:              opts.Profile,
		initPad:              opts.InitialPadPackets,
		padMin:               opts.PadMinBytes,
		padMax:               opts.PadMaxBytes,
		recordCoalesce:       coalesceMode,
		coalesceMaxSegs:      coalesceMax,
		controlPadMax:        opts.ControlPadMaxBytes,
		ifaceMTU:             opts.IfaceMTU,
		baseMTUIPv4:          opts.BaseMTUIPv4,
		baseMTUIPv6:          opts.BaseMTUIPv6,
		pacingOpts:           opts.Pacing,
		plpmtudOpts:          opts.PLPMTUD,
		handshakes:           make(map[tcpstate.FlowKey]*tcpstate.HandshakeConn),
		flows:                make(map[tcpstate.FlowKey]*dataFlow),
		flowsByRemote:        make(map[netip.AddrPort]*dataFlow),
		rxCh:                 make(chan rxPacket, defaultRxQueueLen),
		dgramRxCh:            make(chan dgramRxPacket, defaultDgramRxQueueLen),
		ackWakeCh:            make(chan struct{}, 1),
		dlCh:                 make(chan struct{}),
		ctx:                  connCtx,
		cancel:               cancel,
	}

	key := tcpstate.NewFlowKey(c.localAddr, remAP)
	tcb := tcpstate.NewTCB(key, tcpstate.TCBOptions{IfaceMTU: opts.IfaceMTU})
	hsSend := transport.Send
	if desyncName != desync.StrategyNone {
		hsSend = c.sendHandshakeSegment
	}
	hsConn := tcpstate.NewHandshakeConn(tcb, hsSend, opts.HandshakeOpts)

	c.mu.Lock()
	c.handshakes[key] = hsConn
	c.mu.Unlock()

	c.wg.Add(1)
	go c.rxLoop()

	hsCtx, hsCancel := context.WithTimeout(ctx, hsTimeout)
	defer hsCancel()

	// Phase A1: Linux 3-way Shadow TCP handshake.
	if err := hsConn.DialHandshake(hsCtx); err != nil {
		_ = hsConn.Close()
		_ = c.Close()
		return nil, fmt.Errorf("%w: %w", ErrSynHandshakeFailed, err)
	}

	// Phase A2: Real uTLS 1.3 handshake with masked SessionID auth.
	keys, err := tls13.ClientHandshake(hsCtx, hsConn, opts.TLS)
	if err != nil {
		_ = hsConn.Close()
		_ = c.Close()
		return nil, fmt.Errorf("wire: dial TLS 1.3 handshake: %w", err)
	}

	// Phase A3: Ensure client TLS Finished is ACKed before atomic Data Mode handoff.
	hsConn.MarkReadDone()
	if err := hsConn.Flush(hsCtx); err != nil {
		_ = hsConn.Close()
		_ = c.Close()
		return nil, fmt.Errorf("wire: flush TLS Finished: %w", err)
	}

	c.mu.Lock()
	snap, leftover := hsConn.Detach()
	flow, err := c.newDataFlow(snap, irconfig.StealthModeTLS13Real, keys.Cipher, keys.ClientToServer, record.DirClientToServer, keys.ServerToClient, record.DirServerToClient)
	if err != nil {
		c.mu.Unlock()
		_ = c.Close()
		return nil, err
	}
	delete(c.handshakes, key)
	c.flows[key] = flow
	c.flowsByRemote[key.Remote] = flow
	c.lastCipher = flow.cipher
	c.mu.Unlock()

	for _, seg := range leftover {
		c.handleDataSegment(flow, seg)
	}

	c.wg.Add(1)
	go c.delayedAckLoop()

	return c, nil
}

// dialStatelessPacketConn establishes a zero-SYN, zero-ClientHello survival session
// using a 0-RTT PSK-authenticated PSH+ACK initiation record, retransmitting cleanly
// under loss until the server confirms with an authenticated AEAD cover record.
func dialStatelessPacketConn(ctx context.Context, transport RawTransport, opts ClientConnOptions) (*StealthPacketConn, error) {
	localAP := transport.LocalAddr()
	if !localAP.IsValid() {
		return nil, errors.New("wire: RawTransport returned invalid LocalAddr")
	}
	remAP := netip.AddrPortFrom(opts.RemoteAddr.Addr().Unmap(), opts.RemoteAddr.Port())
	if !remAP.IsValid() {
		return nil, errors.New("wire: invalid RemoteAddr")
	}
	if len(opts.TLS.PSK) != tls13.PSKLen {
		return nil, tls13.ErrInvalidPSK
	}
	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = defaultHandshakeTimeout
	}
	retryInterval := opts.StatelessRetryInterval
	if retryInterval <= 0 {
		retryInterval = defaultStatelessRetryInterval
	}
	maxRetryInterval := retryInterval * 5
	if maxRetryInterval < 500*time.Millisecond {
		maxRetryInterval = 500 * time.Millisecond
	}

	nowFn := opts.TLS.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	initPayload, clientPriv, err := tls13.EncodeStatelessInitWithCipher(opts.TLS.PSK, nowFn(), opts.TLS.Cipher)
	if err != nil {
		return nil, fmt.Errorf("wire: encode stateless_psk init: %w", err)
	}
	desyncStrat, desyncName, err := resolveConcreteDesync(opts.Desync)
	if err != nil {
		return nil, err
	}
	var dataDesync desync.Strategy
	if desyncStrat != nil && desyncStrat.AffectsData() {
		dataDesync = desyncStrat
	}

	coalesceMode, coalesceMax := normalizeCoalesceSettings(opts.RecordCoalesce, opts.CoalesceMaxSegments)
	connCtx, cancel := context.WithCancel(context.Background())
	c := &StealthPacketConn{
		transport:            transport,
		isServer:             false,
		localAddr:            netip.AddrPortFrom(localAP.Addr().Unmap(), localAP.Port()),
		activeStealthMode:    irconfig.StealthModeStatelessPSK,
		activeDesyncStrategy: desyncName,
		desyncStrategy:       desyncStrat,
		dataDesync:           dataDesync,
		profile:              opts.Profile,
		initPad:              opts.InitialPadPackets,
		padMin:               opts.PadMinBytes,
		padMax:               opts.PadMaxBytes,
		recordCoalesce:       coalesceMode,
		coalesceMaxSegs:      coalesceMax,
		controlPadMax:        opts.ControlPadMaxBytes,
		ifaceMTU:             opts.IfaceMTU,
		baseMTUIPv4:          opts.BaseMTUIPv4,
		baseMTUIPv6:          opts.BaseMTUIPv6,
		pacingOpts:           opts.Pacing,
		plpmtudOpts:          opts.PLPMTUD,
		handshakes:           make(map[tcpstate.FlowKey]*tcpstate.HandshakeConn),
		flows:                make(map[tcpstate.FlowKey]*dataFlow),
		flowsByRemote:        make(map[netip.AddrPort]*dataFlow),
		rxCh:                 make(chan rxPacket, defaultRxQueueLen),
		dgramRxCh:            make(chan dgramRxPacket, defaultDgramRxQueueLen),
		ackWakeCh:            make(chan struct{}, 1),
		dlCh:                 make(chan struct{}),
		ctx:                  connCtx,
		cancel:               cancel,
	}

	key := tcpstate.NewFlowKey(c.localAddr, remAP)
	tcb := tcpstate.NewStatelessEstablishedTCB(key, tcpstate.TCBOptions{IfaceMTU: opts.IfaceMTU})
	initSeg := tcb.BuildDataSegment(initPayload, true)
	if c.dataDesync != nil {
		initSeg = c.dataDesync.TransformData(initSeg)
	}
	initSeq := initSeg.Seq

	pskCopy := make([]byte, len(opts.TLS.PSK))
	copy(pskCopy, opts.TLS.PSK)

	flow := &dataFlow{
		key:           tcb.Key(),
		stealthMode:   irconfig.StealthModeStatelessPSK,
		tcb:           tcb,
		createdNs:     time.Now().UnixNano(),
		readyCh:       make(chan struct{}),
		statelessPriv: clientPriv,
		statelessPSK:  pskCopy,
	}
	flow.awaitingConfirm.Store(true)

	c.mu.Lock()
	c.flows[key] = flow
	c.flowsByRemote[key.Remote] = flow
	c.mu.Unlock()

	c.wg.Add(1)
	go c.rxLoop()

	hsCtx, hsCancel := context.WithTimeout(ctx, hsTimeout)
	defer hsCancel()

	// Send initial 0-RTT PSH+ACK carrying the TLS 1.3 AppData-wrapped X25519 C_pub initiation record.
	if err := c.transport.Send(initSeg); err != nil {
		flow.closed.Store(true)
		_ = c.Close()
		flow.statelessPriv = nil
		clear(flow.statelessPSK)
		flow.statelessPSK = nil
		return nil, fmt.Errorf("wire: send stateless_psk init: %w", err)
	}

	// Wait for mutual-auth confirmation (server's HMAC-authenticated X25519 S_pub confirm
	// record) and PFS directional key derivation before opening readyCh, retransmitting
	// the identical init segment on bounded backoff if lost on the wire.
	curRTO := retryInterval
	timer := time.NewTimer(curRTO)
	defer timer.Stop()

	for {
		select {
		case <-flow.readyCh:
			c.wg.Add(1)
			go c.delayedAckLoop()
			return c, nil
		case <-hsCtx.Done():
			flow.closed.Store(true)
			_ = c.Close()
			flow.statelessPriv = nil
			clear(flow.statelessPSK)
			flow.statelessPSK = nil
			return nil, fmt.Errorf("wire: stateless_psk handshake timeout: %w", hsCtx.Err())
		case <-timer.C:
			flow.txMu.Lock()
			if !flow.closed.Load() && flow.awaitingConfirm.Load() {
				reSeg := flow.tcb.BuildRetransmitSegment(initSeq, initPayload, true)
				if c.dataDesync != nil {
					reSeg = c.dataDesync.TransformData(reSeg)
				}
				_ = c.transport.Send(reSeg)
			}
			flow.txMu.Unlock()
			curRTO *= 2
			if curRTO > maxRetryInterval {
				curRTO = maxRetryInterval
			}
			timer.Reset(curRTO)
		}
	}
}

// NewServerStealthPacketConn creates a Kharej-side StealthPacketConn listener that
// accepts incoming flows according to opts.StealthMode ("tls13_real", "stateless_psk",
// or "auto" supporting both simultaneously on the same tunnel_port), transparently
// relays unauthenticated SYN/TLS probers to FallbackAddr, silently drops invalid
// stateless PSH+ACK probes with 0 reply bytes, and delivers authenticated KCP payloads.
func NewServerStealthPacketConn(transport RawTransport, opts ServerConnOptions) (*StealthPacketConn, error) {
	if transport == nil {
		return nil, errors.New("wire: nil RawTransport")
	}
	mode, err := normalizeStealthMode(opts.StealthMode)
	if err != nil {
		return nil, err
	}
	localAP := transport.LocalAddr()
	if !localAP.IsValid() {
		return nil, errors.New("wire: RawTransport returned invalid LocalAddr")
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = defaultHandshakeTimeout
	}
	if opts.MaxPendingFlows <= 0 {
		opts.MaxPendingFlows = defaultMaxPendingFlows
	}
	if opts.MaxActiveFlows <= 0 {
		opts.MaxActiveFlows = defaultMaxActiveFlows
	}
	if opts.ServerFlowIdleTimeout <= 0 {
		opts.ServerFlowIdleTimeout = defaultServerFlowIdleTimeout
	}
	if opts.TLS.ReplayCache == nil {
		opts.TLS.ReplayCache = tls13.NewReplayCache(0)
	}

	defaultActiveMode := irconfig.StealthModeTLS13Real
	if mode == irconfig.StealthModeStatelessPSK {
		defaultActiveMode = irconfig.StealthModeStatelessPSK
	}
	desyncStrat, desyncName, err := resolveConcreteDesync(opts.Desync)
	if err != nil {
		return nil, err
	}
	var dataDesync desync.Strategy
	if desyncStrat != nil && desyncStrat.AffectsData() {
		dataDesync = desyncStrat
	}

	coalesceMode, coalesceMax := normalizeCoalesceSettings(opts.RecordCoalesce, opts.CoalesceMaxSegments)
	connCtx, cancel := context.WithCancel(context.Background())
	c := &StealthPacketConn{
		transport:            transport,
		isServer:             true,
		localAddr:            netip.AddrPortFrom(localAP.Addr().Unmap(), localAP.Port()),
		serverOpts:           opts,
		serverMode:           mode,
		activeStealthMode:    defaultActiveMode,
		activeDesyncStrategy: desyncName,
		desyncStrategy:       desyncStrat,
		dataDesync:           dataDesync,
		profile:              opts.Profile,
		initPad:           opts.InitialPadPackets,
		padMin:            opts.PadMinBytes,
		padMax:            opts.PadMaxBytes,
		recordCoalesce:    coalesceMode,
		coalesceMaxSegs:   coalesceMax,
		controlPadMax:     opts.ControlPadMaxBytes,
		ifaceMTU:          opts.IfaceMTU,
		baseMTUIPv4:       opts.BaseMTUIPv4,
		baseMTUIPv6:       opts.BaseMTUIPv6,
		pacingOpts:        opts.Pacing,
		plpmtudOpts:       opts.PLPMTUD,
		handshakes:        make(map[tcpstate.FlowKey]*tcpstate.HandshakeConn),
		flows:             make(map[tcpstate.FlowKey]*dataFlow),
		flowsByRemote:     make(map[netip.AddrPort]*dataFlow),
		rxCh:              make(chan rxPacket, defaultRxQueueLen),
		dgramRxCh:         make(chan dgramRxPacket, defaultDgramRxQueueLen),
		ackWakeCh:         make(chan struct{}, 1),
		dlCh:              make(chan struct{}),
		ctx:               connCtx,
		cancel:            cancel,
	}

	c.wg.Add(2)
	go c.rxLoop()
	go c.delayedAckLoop()
	return c, nil
}

func (c *StealthPacketConn) newDataFlow(
	snap tcpstate.StateSnapshot,
	stealthMode string,
	cipherName string,
	txKey [32]byte,
	txDir byte,
	rxKey [32]byte,
	rxDir byte,
) (*dataFlow, error) {
	tcb := tcpstate.NewTCBFromSnapshot(snap, nil)
	return c.newDataFlowFromTCB(tcb, stealthMode, cipherName, txKey, txDir, rxKey, rxDir)
}

func (c *StealthPacketConn) buildFlowControllers(tcb *tcpstate.TCB, stealthMode string) (*Pacer, *PLPMTUD) {
	pOpts := c.pacingOpts
	pOpts.StealthMode = stealthMode
	if pOpts.MSS <= 0 {
		pOpts.MSS = tcb.EffectivePayloadMSS()
	}
	var pacer *Pacer
	if pOpts.Enabled {
		pacer = NewPacer(pOpts)
	}

	mtuOpts := c.plpmtudOpts
	mtuOpts.IsIPv6 = tcb.Key().IsIPv6()
	mtuOpts.MaxWireMSS = tcb.EffectivePayloadMSS()
	if mtuOpts.BasePayloadMTU <= 0 {
		if mtuOpts.IsIPv6 && c.baseMTUIPv6 > 0 {
			mtuOpts.BasePayloadMTU = c.baseMTUIPv6
		} else if !mtuOpts.IsIPv6 && c.baseMTUIPv4 > 0 {
			mtuOpts.BasePayloadMTU = c.baseMTUIPv4
		}
	}
	remote := tcb.Key().Remote
	origCB := mtuOpts.OnMTUChange
	mtuOpts.OnMTUChange = func(newPayloadMTU int) {
		if origCB != nil {
			origCB(newPayloadMTU)
		}
		c.dgramHandlerMu.RLock()
		h := c.mtuHandler
		c.dgramHandlerMu.RUnlock()
		if h != nil {
			h(remote, newPayloadMTU)
		}
	}
	var plpmtud *PLPMTUD
	if mtuOpts.Enabled {
		plpmtud = NewPLPMTUD(mtuOpts)
	}
	return pacer, plpmtud
}

func (c *StealthPacketConn) newDataFlowFromTCB(
	tcb *tcpstate.TCB,
	stealthMode string,
	cipherName string,
	txKey [32]byte,
	txDir byte,
	rxKey [32]byte,
	rxDir byte,
) (*dataFlow, error) {
	framer, err := record.NewFramer(record.FramerOptions{
		Key:                txKey,
		Cipher:             cipherName,
		Direction:          txDir,
		InitialSeq:         tcb.SndNxt(),
		EffectiveMSS:       tcb.EffectivePayloadMSS(),
		InitialPadPackets:  c.initPad,
		PadMinBytes:        c.padMin,
		PadMaxBytes:        c.padMax,
		ControlPadMaxBytes: c.controlPadMax,
	})
	if err != nil {
		return nil, err
	}
	deframer, err := record.NewDeframer(record.DeframerOptions{
		Key:        rxKey,
		Cipher:     cipherName,
		Direction:  rxDir,
		InitialSeq: tcb.RcvNxt(),
	})
	if err != nil {
		return nil, err
	}
	pacer, plpmtud := c.buildFlowControllers(tcb, stealthMode)
	return &dataFlow{
		key:         tcb.Key(),
		stealthMode: stealthMode,
		cipher:      framer.Cipher(),
		tcb:         tcb,
		framer:      framer,
		deframer:    deframer,
		pacer:       pacer,
		plpmtud:     plpmtud,
		createdNs:   time.Now().UnixNano(),
	}, nil
}

func (c *StealthPacketConn) rxLoop() {
	defer c.wg.Done()
	for {
		seg, err := c.transport.Recv(c.ctx)
		if err != nil {
			if c.ctx.Err() != nil || errors.Is(err, tcpstate.ErrClosed) {
				return
			}
			continue
		}
		c.dispatchSegment(seg)
	}
}

func (c *StealthPacketConn) dispatchSegment(seg tcpstate.Segment) {
	key := seg.FlowKey()

	c.mu.RLock()
	hs := c.handshakes[key]
	flow := c.flows[key]
	c.mu.RUnlock()

	if hs != nil {
		if hs.Deliver(seg) {
			return
		}
		// Handshake just detached concurrently: re-check Data Mode map.
		c.mu.RLock()
		flow = c.flows[key]
		c.mu.RUnlock()
	}

	if flow != nil {
		c.handleDataSegment(flow, seg)
		return
	}

	// On server, demultiplex incoming unknown 4-tuples by configured stealth.mode.
	if c.isServer {
		if seg.Flags.SYN && !seg.Flags.ACK && !seg.Flags.RST {
			if c.serverMode == irconfig.StealthModeTLS13Real || c.serverMode == irconfig.StealthModeAuto {
				c.acceptNewFlow(key, seg)
			}
			return
		}
		if seg.Flags.ACK && !seg.Flags.SYN && !seg.Flags.RST &&
			len(seg.Payload) >= tls13.StatelessHeaderLen {
			if c.serverMode == irconfig.StealthModeStatelessPSK || c.serverMode == irconfig.StealthModeAuto {
				c.acceptStatelessFlow(key, seg)
			}
			return
		}
	}
}

func (c *StealthPacketConn) acceptStatelessFlow(key tcpstate.FlowKey, seg tcpstate.Segment) {
	nowFn := c.serverOpts.TLS.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	clientPub, clientCipherPref, hasCipherMeta, consumed, ok := tls13.VerifyStatelessInitWithCipher(
		c.serverOpts.TLS.PSK,
		seg.Payload,
		nowFn(),
		c.serverOpts.TLS.ReplayWindow,
		c.serverOpts.TLS.ReplayCache,
	)
	if !ok {
		// Unauthenticated or replayed PSH+ACK: silent drop with 0 packets sent back.
		return
	}

	chosenCipher := tls13.NegotiateStatelessCipher(c.serverOpts.TLS.Cipher, clientCipherPref, hasCipherMeta)
	confirmPayload, keys, err := tls13.EncodeStatelessConfirmWithCipher(c.serverOpts.TLS.PSK, clientPub, chosenCipher)
	if err != nil {
		return
	}

	tcb := tcpstate.NewStatelessEstablishedServerTCB(key, seg, uint32(consumed), tcpstate.TCBOptions{IfaceMTU: c.ifaceMTU})
	confirmSeg := tcb.BuildDataSegment(confirmPayload, true)
	confirmSeq := confirmSeg.Seq

	flow, err := c.newDataFlowFromTCB(
		tcb,
		irconfig.StealthModeStatelessPSK,
		keys.Cipher,
		keys.ServerToClient,
		record.DirServerToClient,
		keys.ClientToServer,
		record.DirClientToServer,
	)
	if err != nil {
		return
	}
	flow.statelessConfirmSeq = confirmSeq
	flow.statelessConfirmPayload = confirmPayload
	// If an authenticated stateless client initiated with custom data flags (e.g., A, FPA, PA+ECE
	// to survive a PA-filtering censor), mirror those flags on outbound replies for this flow.
	defaultDataFlags := tcpstate.TCPFlags{PSH: true, ACK: true}
	if seg.Flags != defaultDataFlags {
		flow.hasCustomReplyFlags = true
		flow.customReplyFlags = seg.Flags
	}
	confirmSeg = c.applyDataFlags(flow, confirmSeg)

	c.mu.Lock()
	if _, exists := c.flows[key]; exists {
		c.mu.Unlock()
		return
	}
	if _, exists := c.handshakes[key]; exists {
		c.mu.Unlock()
		return
	}
	c.enforceMaxActiveFlowsLocked()
	c.flows[key] = flow
	c.flowsByRemote[key.Remote] = flow
	c.lastFlowMode = irconfig.StealthModeStatelessPSK
	c.lastCipher = flow.cipher
	c.mu.Unlock()

	// Send the HMAC-authenticated ephemeral X25519 S_pub confirm record wrapped in a
	// 5-byte TLS 1.3 AppData header to mutually authenticate and establish PFS keys.
	flow.txMu.Lock()
	if !flow.closed.Load() {
		_ = c.transport.Send(confirmSeg)
	}
	flow.txMu.Unlock()

	// If GRO coalesced Data Mode TLS records immediately behind the init record, process them now.
	if len(seg.Payload) > consumed {
		tail := seg
		tail.Seq = seg.Seq + uint32(consumed)
		tail.Payload = seg.Payload[consumed:]
		c.handleDataSegment(flow, tail)
	}
}

func (c *StealthPacketConn) enforceMaxActiveFlowsLocked() {
	maxFlows := c.serverOpts.MaxActiveFlows
	if maxFlows <= 0 {
		return
	}
	for len(c.flows) >= maxFlows {
		var oldest *dataFlow
		var oldestTs int64
		for _, f := range c.flows {
			ts := f.lastActivityNs()
			if oldest == nil || ts < oldestTs {
				oldest = f
				oldestTs = ts
			}
		}
		if oldest == nil {
			return
		}
		delete(c.flows, oldest.key)
		if cur := c.flowsByRemote[oldest.key.Remote]; cur == oldest {
			delete(c.flowsByRemote, oldest.key.Remote)
		}
		oldest.closed.Store(true)
	}
}

func (c *StealthPacketConn) acceptNewFlow(key tcpstate.FlowKey, syn tcpstate.Segment) {
	c.mu.Lock()
	if _, exists := c.handshakes[key]; exists {
		c.mu.Unlock()
		return
	}
	if len(c.handshakes) >= c.serverOpts.MaxPendingFlows {
		c.mu.Unlock()
		return
	}
	tcb := tcpstate.NewTCB(key, tcpstate.TCBOptions{IfaceMTU: c.ifaceMTU})
	hsConn := tcpstate.NewHandshakeConn(tcb, c.transport.Send, c.serverOpts.HandshakeOpts)
	c.handshakes[key] = hsConn
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()

		hsCtx, cancel := context.WithTimeout(c.ctx, c.serverOpts.HandshakeTimeout)
		defer cancel()

		if err := hsConn.AcceptHandshake(hsCtx, syn); err != nil {
			c.cleanupHandshake(key, hsConn)
			return
		}

		res, err := tls13.ServerAccept(hsCtx, hsConn, c.serverOpts.TLS)
		if err != nil || !res.Authenticated {
			// Prober fallback already completed (or handshake aborted): send graceful FIN.
			c.cleanupHandshake(key, hsConn)
			return
		}

		// Authenticated client! Atomically transition 4-tuple into zero-HoL Data Mode.
		hsConn.MarkReadDone()
		c.mu.Lock()
		snap, leftover := hsConn.Detach()

		flow, err := c.newDataFlow(snap, irconfig.StealthModeTLS13Real, res.Keys.Cipher, res.Keys.ServerToClient, record.DirServerToClient, res.Keys.ClientToServer, record.DirClientToServer)
		if err != nil {
			delete(c.handshakes, key)
			c.mu.Unlock()
			return
		}

		delete(c.handshakes, key)
		c.enforceMaxActiveFlowsLocked()
		c.flows[key] = flow
		c.flowsByRemote[key.Remote] = flow
		c.lastFlowMode = irconfig.StealthModeTLS13Real
		c.lastCipher = flow.cipher
		c.mu.Unlock()

		for _, lseg := range leftover {
			c.handleDataSegment(flow, lseg)
		}
	}()
}

func (c *StealthPacketConn) cleanupHandshake(key tcpstate.FlowKey, hsConn *tcpstate.HandshakeConn) {
	c.mu.Lock()
	if cur := c.handshakes[key]; cur == hsConn {
		delete(c.handshakes, key)
	}
	c.mu.Unlock()
	_ = hsConn.Close()
}

func (c *StealthPacketConn) scheduleAck(flow *dataFlow) {
	flow.ackPending.Store(true)
	select {
	case c.ackWakeCh <- struct{}{}:
	default:
	}
}

func (c *StealthPacketConn) handleDataSegment(flow *dataFlow, seg tcpstate.Segment) {
	if flow.closed.Load() {
		return
	}
	if seg.Flags.RST {
		c.removeFlow(flow, false)
		return
	}

	// Client-side stateless_psk PFS handshake completion: authenticate server's S_pub
	// confirm record and derive directional ChaCha20-Poly1305 keys before opening readyCh.
	if flow.awaitingConfirm.Load() {
		if len(seg.Payload) < tls13.StatelessConfirmHeaderLen {
			return
		}
		keys, consumed, ok := tls13.VerifyStatelessConfirm(flow.statelessPSK, flow.statelessPriv, seg.Payload)
		if !ok {
			return
		}

		shouldAck, _ := flow.tcb.OnDataModeSegment(seg)
		confirmEndSeq := seg.Seq + uint32(consumed)

		flow.txMu.Lock()
		if flow.closed.Load() {
			flow.txMu.Unlock()
			return
		}
		framer, err := record.NewFramer(record.FramerOptions{
			Key:                keys.ClientToServer,
			Cipher:             keys.Cipher,
			Direction:          record.DirClientToServer,
			InitialSeq:         flow.tcb.SndNxt(),
			EffectiveMSS:       flow.tcb.EffectivePayloadMSS(),
			InitialPadPackets:  c.initPad,
			PadMinBytes:        c.padMin,
			PadMaxBytes:        c.padMax,
			ControlPadMaxBytes: c.controlPadMax,
		})
		if err != nil {
			flow.txMu.Unlock()
			return
		}
		deframer, err := record.NewDeframer(record.DeframerOptions{
			Key:        keys.ServerToClient,
			Cipher:     keys.Cipher,
			Direction:  record.DirServerToClient,
			InitialSeq: confirmEndSeq,
		})
		if err != nil {
			flow.txMu.Unlock()
			return
		}
		pacer, plpmtud := c.buildFlowControllers(flow.tcb, irconfig.StealthModeStatelessPSK)
		flow.framer = framer
		flow.deframer = deframer
		flow.cipher = framer.Cipher()
		flow.pacer = pacer
		flow.plpmtud = plpmtud
		flow.statelessConfirmEnd = confirmEndSeq
		flow.hasConfirmEnd = true
		flow.statelessPriv = nil
		clear(flow.statelessPSK)
		flow.statelessPSK = nil
		flow.awaitingConfirm.Store(false)
		flow.lastRxNs.Store(time.Now().UnixNano())
		flow.txMu.Unlock()

		c.mu.Lock()
		c.lastCipher = flow.cipher
		c.mu.Unlock()

		flow.markReady()

		// If GRO coalesced Data Mode records immediately behind the confirm record, decode them now.
		if len(seg.Payload) > consumed {
			tailPayload := seg.Payload[consumed:]
			c.processDecodedRecords(flow, confirmEndSeq, tailPayload)
		}

		if shouldAck {
			c.scheduleAck(flow)
		}
		return
	}

	if rtt, ok := flow.tcb.EstimateRTT(seg); ok && flow.pacer != nil {
		flow.pacer.ObserveRTT(rtt)
	}

	shouldAck, isOldRetransmit := flow.tcb.OnDataModeSegment(seg)

	segEnd := seg.Seq + uint32(len(seg.Payload))
	isDuplicateConfirm := flow.hasConfirmEnd && tcpstate.SeqBeforeOrEqual(segEnd, flow.statelessConfirmEnd)

	if len(seg.Payload) > 0 && !isOldRetransmit && !isDuplicateConfirm {
		c.processDecodedRecords(flow, seg.Seq, seg.Payload)
	}

	if seg.Flags.FIN && len(seg.Payload) == 0 {
		// Peer initiated graceful FIN teardown: ACK and reply FIN+ACK.
		flow.txMu.Lock()
		if !flow.closed.Swap(true) {
			finAck := flow.tcb.BuildFIN()
			_ = c.transport.Send(finAck)
		}
		flow.txMu.Unlock()
		c.removeFlow(flow, false)
		return
	}

	// If a stateless client retransmits its 0-RTT init packet because our initial confirm
	// reply was lost, retransmit the exact HMAC-authenticated S_pub confirm record at its
	// original TCP sequence number without advancing sndNxt or framer extSeq.
	if isOldRetransmit && c.isServer && flow.stealthMode == irconfig.StealthModeStatelessPSK &&
		!flow.hasDataRx.Load() && len(flow.statelessConfirmPayload) > 0 {
		flow.txMu.Lock()
		if !flow.closed.Load() {
			reConfirm := flow.tcb.BuildRetransmitSegment(flow.statelessConfirmSeq, flow.statelessConfirmPayload, true)
			reConfirm = c.applyDataFlags(flow, reConfirm)
			_ = c.transport.Send(reConfirm)
		}
		flow.txMu.Unlock()
		return
	}

	if shouldAck {
		c.scheduleAck(flow)
	}
}

func (c *StealthPacketConn) removeFlow(flow *dataFlow, sendFIN bool) {
	if flow.pacer != nil {
		c.closedPacedPackets.Add(flow.pacer.Stats().PacedPackets)
	}
	c.mu.Lock()
	if cur := c.flows[flow.key]; cur == flow {
		delete(c.flows, flow.key)
	}
	if cur := c.flowsByRemote[flow.key.Remote]; cur == flow {
		delete(c.flowsByRemote, flow.key.Remote)
	}
	c.mu.Unlock()

	if sendFIN {
		flow.txMu.Lock()
		if !flow.closed.Swap(true) {
			fin := flow.tcb.BuildFIN()
			_ = c.transport.Send(fin)
		}
		flow.txMu.Unlock()
	} else {
		flow.closed.Store(true)
	}
}

func (c *StealthPacketConn) delayedAckLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(defaultDelayedAckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.ackWakeCh:
			c.flushPendingAcks(time.Now(), false)
		case now := <-ticker.C:
			c.flushPendingAcks(now, true)
		}
	}
}

func (c *StealthPacketConn) flushPendingAcks(now time.Time, checkDelayedAndIdle bool) {
	idleTimeout := c.serverOpts.ServerFlowIdleTimeout

	c.mu.RLock()
	var due []*dataFlow
	var idle []*dataFlow
	for _, f := range c.flows {
		if f.closed.Load() {
			continue
		}
		if checkDelayedAndIdle && c.isServer && idleTimeout > 0 {
			if now.Sub(time.Unix(0, f.lastActivityNs())) >= idleTimeout {
				idle = append(idle, f)
				continue
			}
		}
		if f.ackPending.Load() || (checkDelayedAndIdle && f.tcb.ShouldDelayedAck(now)) {
			due = append(due, f)
		}
	}
	c.mu.RUnlock()

	for _, f := range idle {
		c.removeFlow(f, false)
	}

	for _, f := range due {
		if f.closed.Load() {
			continue
		}
		f.txMu.Lock()
		if !f.closed.Load() {
			pending := f.ackPending.Swap(false)
			if (pending && f.tcb.NeedAck()) || (checkDelayedAndIdle && f.tcb.ShouldDelayedAck(time.Now())) {
				ack := f.tcb.BuildPureACK()
				_ = c.transport.Send(ack)
			}
		}
		f.txMu.Unlock()
	}
}

// ReadFrom implements net.PacketConn.ReadFrom, delivering authenticated KCP datagrams.
func (c *StealthPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.dlMu.Lock()
		dl := c.readDeadline
		dlCh := c.dlCh
		c.dlMu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case item := <-c.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, item.data)
			return n, item.addr, nil
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-c.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, ErrConnClosed
		case <-timerC:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

// WriteTo implements net.PacketConn.WriteTo, sealing p into a single sequence-bound
// TLS 1.3 Application Data record aligned to one Shadow TCP segment.
func (c *StealthPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.ctx.Err() != nil {
		return 0, ErrConnClosed
	}

	c.dlMu.Lock()
	dl := c.writeDeadline
	c.dlMu.Unlock()
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}

	remAP, err := tcpstate.AddrPortFromNetAddr(addr)
	if err != nil {
		return 0, err
	}

	c.mu.RLock()
	flow := c.flowsByRemote[remAP]
	c.mu.RUnlock()
	if flow == nil {
		return 0, fmt.Errorf("%w: %s", ErrNoActiveFlow, remAP)
	}

	// Adaptive TX packet pacing (direct, zero-queue, zero-goroutine):
	// Pure KCP ACKs bypass pacing for minimum RTT. Data packets pace directly
	// BEFORE acquiring flow.txMu so pure ACKs, UDP bypass datagrams, and PLPMTUD
	// probe ACKs are never blocked, and KCP's segment timestamps reflect true wire TX time.
	var isRetrans bool
	if flow.pacer != nil {
		var isPureAck bool
		isPureAck, isRetrans = flow.pacer.ObserveKCPTx(p)
		if flow.pacer.Enabled() && !isPureAck {
			paceCtx := c.ctx
			var cancel context.CancelFunc
			if !dl.IsZero() {
				paceCtx, cancel = context.WithDeadline(c.ctx, dl)
			}
			paceErr := flow.pacer.Pace(paceCtx, len(p)+record.TotalOverhead)
			if cancel != nil {
				cancel()
			}
			if paceErr != nil {
				if errors.Is(paceErr, context.DeadlineExceeded) {
					return 0, os.ErrDeadlineExceeded
				}
				return 0, ErrConnClosed
			}
		}
	}

	return c.sendKCPDirect(flow, p, isRetrans)
}

func (c *StealthPacketConn) sendKCPDirect(flow *dataFlow, p []byte, isRetrans bool) (int, error) {
	flow.txMu.Lock()
	if flow.closed.Load() || flow.framer == nil {
		flow.txMu.Unlock()
		return 0, ErrConnClosed
	}

	wireRec, _, err := flow.framer.SealInto(flow.sealBuf, p)
	if err != nil {
		flow.txMu.Unlock()
		return 0, err
	}
	if cap(flow.sealBuf) < cap(wireRec) {
		flow.sealBuf = wireRec[:0]
	}
	seg := flow.tcb.BuildDataSegment(wireRec, true)
	seg = c.applyDataFlags(flow, seg)
	flow.ackPending.Store(false)
	sendErr := c.transport.Send(seg)
	flow.txMu.Unlock()

	if sendErr != nil {
		return 0, sendErr
	}
	c.txWireBytes.Add(uint64(len(wireRec)))

	// In-band RFC 8899 PLPMTUD: strictly active-traffic-driven (zero idle probes).
	if flow.plpmtud != nil && flow.plpmtud.Enabled() {
		if req, ok := flow.plpmtud.OnPacketSent(len(wireRec), isRetrans); ok {
			c.sendProbe(flow, req)
		}
	}

	return len(p), nil
}

// SetFlowLossRate updates the live rolling loss rate for remote (called by irproto)
// so adaptive burst record coalescing immediately snaps back to 1-segment zero-HoL when loss >= 1.0%.
func (c *StealthPacketConn) SetFlowLossRate(remote netip.AddrPort, lossRate float64) {
	if lossRate < 0 {
		lossRate = 0
	}
	if lossRate > 1 {
		lossRate = 1
	}
	rem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.mu.RLock()
	flow := c.flowsByRemote[rem]
	c.mu.RUnlock()
	if flow != nil {
		flow.lossRateBits.Store(math.Float64bits(lossRate))
		flow.lossObserved.Store(true)
		if lossRate >= 0.01 {
			flow.coalesceLockedOut.Store(true)
		} else if lossRate < 0.004 {
			flow.coalesceLockedOut.Store(false)
		}
	}
}

func (c *StealthPacketConn) canCoalesceFlow(flow *dataFlow) bool {
	if flow == nil {
		return false
	}
	// Strict Safety Guard (ALL conditions MUST hold):
	// 1. Stealth mode is tls13_real (NEVER in stateless_psk).
	// 2. Profile is NOT rescue.
	// 3. Coalescing config is "auto" (not "off").
	// 4. At least one loss observation has completed AND rolling loss rate is strictly < 1.0%
	//    (with 0.4% re-enable hysteresis so lucky windows on 2-3% loss links never re-trigger coalescing).
	if c.recordCoalesce != irconfig.RecordCoalesceAuto {
		return false
	}
	if flow.stealthMode != irconfig.StealthModeTLS13Real {
		return false
	}
	if c.profile == irconfig.ProfileRescue {
		return false
	}
	if !flow.lossObserved.Load() || flow.coalesceLockedOut.Load() {
		return false
	}
	if math.Float64frombits(flow.lossRateBits.Load()) >= 0.01 {
		return false
	}
	return true
}

// WriteBatchTo seals a ready burst of outbound frames and flushes all resulting TCP segments
// in a single BatchRawTransport.SendBatch (sendmmsg(2)) syscall.
// When all safety guards hold (tls13_real, !rescue, loss < 1.0%, record_coalesce="auto", len(pkts) >= 2),
// frames are coalesced into multi-segment TLS 1.3 Application Data records (17 03 03 <totalLen>)
// spanning 2..coalesce_max_segments contiguous TCP segments to defeat single-segment ML-DPI classifiers.
func (c *StealthPacketConn) WriteBatchTo(pkts [][]byte, addr net.Addr) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	if len(pkts) == 1 {
		return c.WriteTo(pkts[0], addr)
	}
	if c.ctx.Err() != nil {
		return 0, ErrConnClosed
	}

	remAP, err := tcpstate.AddrPortFromNetAddr(addr)
	if err != nil {
		return 0, err
	}
	c.mu.RLock()
	flow := c.flowsByRemote[remAP]
	c.mu.RUnlock()
	if flow == nil {
		return 0, fmt.Errorf("%w: %s", ErrNoActiveFlow, remAP)
	}

	coalesce := c.canCoalesceFlow(flow)

	flow.txMu.Lock()
	if flow.closed.Load() || flow.framer == nil {
		flow.txMu.Unlock()
		return 0, ErrConnClosed
	}

	effMSS := flow.framer.EffectiveMSS()
	maxCoalescedWire := c.coalesceMaxSegs * effMSS
	if maxCoalescedWire > record.MaxRecordWireLen {
		maxCoalescedWire = record.MaxRecordWireLen
	}

	segs := make([]tcpstate.Segment, 0, len(pkts)+2)
	var totalWireBytes uint64
	var totalPayloadBytes int
	bufIdx := 0
	nextBatchBuf := func() []byte {
		for len(flow.batchSealBufs) <= bufIdx {
			flow.batchSealBufs = append(flow.batchSealBufs, nil)
		}
		b := flow.batchSealBufs[bufIdx]
		bufIdx++
		return b
	}
	saveBatchBuf := func(slot int, wireRec []byte) {
		if cap(flow.batchSealBufs[slot]) < cap(wireRec) {
			flow.batchSealBufs[slot] = wireRec[:0]
		}
	}

	if coalesce {
		idx := 0
		for idx < len(pkts) {
			// Pack consecutive frames that fit within maxCoalescedWire (2..coalesceMaxSegs TCP segments).
			end := idx
			innerSum := 0
			for end < len(pkts) {
				candInner := innerSum + 2 + len(pkts[end])
				candWire := record.TotalOverhead + candInner
				if end > idx && (candWire > maxCoalescedWire || candInner > 0xFFFF) {
					break
				}
				innerSum = candInner
				end++
				// Cap frames per coalesced record so wire length stays within coalesceMaxSegs segments.
				if end-idx >= c.coalesceMaxSegs {
					break
				}
			}

			slot := bufIdx
			dst := nextBatchBuf()
			if end-idx >= 2 && record.TotalOverhead+innerSum <= maxCoalescedWire {
				wireRec, _, sealErr := flow.framer.SealCoalescedInto(dst, pkts[idx:end])
				if sealErr != nil {
					flow.txMu.Unlock()
					return 0, sealErr
				}
				saveBatchBuf(slot, wireRec)
				// Slice coalesced TLS record across contiguous TCP segments (PSH=true ONLY on final segment).
				for off := 0; off < len(wireRec); off += effMSS {
					stop := off + effMSS
					if stop > len(wireRec) {
						stop = len(wireRec)
					}
					isLast := stop == len(wireRec)
					segs = append(segs, c.applyDataFlags(flow, flow.tcb.BuildDataSegment(wireRec[off:stop], isLast)))
				}
				totalWireBytes += uint64(len(wireRec))
				for _, p := range pkts[idx:end] {
					totalPayloadBytes += len(p)
				}
				c.coalescedRecords.Add(1)
			} else {
				// Single frame fallback (1-segment zero-HoL TLS record).
				wireRec, _, sealErr := flow.framer.SealInto(dst, pkts[idx])
				if sealErr != nil {
					flow.txMu.Unlock()
					return 0, sealErr
				}
				saveBatchBuf(slot, wireRec)
				segs = append(segs, c.applyDataFlags(flow, flow.tcb.BuildDataSegment(wireRec, true)))
				totalWireBytes += uint64(len(wireRec))
				totalPayloadBytes += len(pkts[idx])
				end = idx + 1
			}
			idx = end
		}
	} else {
		// Safety guard snapped off coalescing (loss >= 1%, stateless_psk, rescue, or off):
		// emit 100% 1-segment zero-HoL records, each in its own distinct buffer, amortized via SendBatch!
		for _, p := range pkts {
			slot := bufIdx
			dst := nextBatchBuf()
			wireRec, _, sealErr := flow.framer.SealInto(dst, p)
			if sealErr != nil {
				flow.txMu.Unlock()
				return 0, sealErr
			}
			saveBatchBuf(slot, wireRec)
			segs = append(segs, c.applyDataFlags(flow, flow.tcb.BuildDataSegment(wireRec, true)))
			totalWireBytes += uint64(len(wireRec))
			totalPayloadBytes += len(p)
		}
	}

	flow.ackPending.Store(false)
	var sendErr error
	if bt, ok := c.transport.(BatchRawTransport); ok && len(segs) > 1 {
		sendErr = bt.SendBatch(segs)
		if sendErr == nil {
			c.batchedSendCalls.Add(1)
			c.batchedSegments.Add(uint64(len(segs)))
		}
	} else {
		for _, seg := range segs {
			if err := c.transport.Send(seg); err != nil {
				sendErr = err
				break
			}
		}
	}
	flow.txMu.Unlock()

	if sendErr != nil {
		return 0, sendErr
	}
	c.txWireBytes.Add(totalWireBytes)

	if flow.plpmtud != nil && flow.plpmtud.Enabled() {
		for _, seg := range segs {
			if req, ok := flow.plpmtud.OnPacketSent(len(seg.Payload), false); ok {
				c.sendProbe(flow, req)
			}
		}
	}

	return totalPayloadBytes, nil
}

// WriteDatagramTo transmits an unreliable UDP bypass datagram wrapped in an encrypted
// FlagDatagram TLS 1.3 Application Data record, completely bypassing KCP and smux.
func (c *StealthPacketConn) WriteDatagramTo(p []byte, addr net.Addr) (int, error) {
	if c.ctx.Err() != nil {
		return 0, ErrConnClosed
	}

	remAP, err := tcpstate.AddrPortFromNetAddr(addr)
	if err != nil {
		return 0, err
	}

	c.mu.RLock()
	flow := c.flowsByRemote[remAP]
	c.mu.RUnlock()
	if flow == nil {
		return 0, fmt.Errorf("%w: %s", ErrNoActiveFlow, remAP)
	}

	maxPayload := c.flowMaxPayload(flow)
	if maxPayload > 0 && len(p) > maxPayload {
		return 0, fmt.Errorf("%w: datagram=%d max=%d", record.ErrPayloadTooLarge, len(p), maxPayload)
	}

	flow.txMu.Lock()
	if flow.closed.Load() || flow.framer == nil {
		flow.txMu.Unlock()
		return 0, ErrConnClosed
	}
	wireRec, _, err := flow.framer.SealDatagramInto(flow.sealBuf, p)
	if err != nil {
		flow.txMu.Unlock()
		return 0, err
	}
	if cap(flow.sealBuf) < cap(wireRec) {
		flow.sealBuf = wireRec[:0]
	}
	seg := flow.tcb.BuildDataSegment(wireRec, true)
	seg = c.applyDataFlags(flow, seg)
	flow.ackPending.Store(false)
	sendErr := c.transport.Send(seg)
	flow.txMu.Unlock()

	if sendErr != nil {
		return 0, sendErr
	}
	c.txWireBytes.Add(uint64(len(wireRec)))
	c.udpBypassTxPackets.Add(1)
	return len(p), nil
}

// SetDatagramHandler installs a non-blocking callback invoked for every authenticated
// FlagDatagram payload received on any flow. Passing nil reverts to buffered ReadDatagramFrom.
func (c *StealthPacketConn) SetDatagramHandler(fn func(remote netip.AddrPort, payload []byte)) {
	c.dgramHandlerMu.Lock()
	c.dgramHandler = fn
	c.dgramHandlerMu.Unlock()
}

// SetMTUChangeHandler installs a callback invoked whenever PLPMTUD raises or snaps back
// a flow's confirmed payload MTU.
func (c *StealthPacketConn) SetMTUChangeHandler(fn func(remote netip.AddrPort, newPayloadMTU int)) {
	c.dgramHandlerMu.Lock()
	c.mtuHandler = fn
	c.dgramHandlerMu.Unlock()
}

// ReadDatagramFrom reads the next authenticated FlagDatagram payload from the bounded
// bypass receive queue (used when no SetDatagramHandler callback is installed).
func (c *StealthPacketConn) ReadDatagramFrom(ctx context.Context) ([]byte, netip.AddrPort, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case item := <-c.dgramRxCh:
		return item.data, item.remote, nil
	case <-c.ctx.Done():
		return nil, netip.AddrPort{}, ErrConnClosed
	case <-ctx.Done():
		return nil, netip.AddrPort{}, ctx.Err()
	}
}

func (c *StealthPacketConn) processDecodedRecords(flow *dataFlow, segSeq uint32, payload []byte) {
	beforeDecoded := flow.deframer.Stats().RecordsDecoded
	recs := flow.deframer.FeedRecords(segSeq, payload)
	afterDecoded := flow.deframer.Stats().RecordsDecoded
	if afterDecoded > beforeDecoded {
		flow.lastRxNs.Store(time.Now().UnixNano())
		flow.markReady()
		if flow.plpmtud != nil && flow.plpmtud.Enabled() {
			flow.plpmtud.OnPeerProgress()
		}
	}

	remoteAddr := flow.key.RemoteUDPAddr()
	for _, rec := range recs {
		switch {
		case rec.Flags&record.FlagDatagram != 0:
			flow.hasDataRx.Store(true)
			c.udpBypassRxPackets.Add(1)
			c.dispatchDatagram(flow.key.Remote, rec.Payload)

		case rec.Flags&record.FlagProbe != 0:
			if _, _, ok := DecodeProbePayload(rec.Payload); ok {
				c.sendProbeAck(flow, rec.Payload)
			}

		case rec.Flags&record.FlagProbeAck != 0:
			if probeID, targetWire, ok := DecodeProbePayload(rec.Payload); ok && flow.plpmtud != nil {
				flow.plpmtud.OnProbeAck(probeID, targetWire)
			}

		default:
			if len(rec.Payload) == 0 {
				continue
			}
			flow.hasDataRx.Store(true)
			if flow.pacer != nil {
				flow.pacer.ObserveKCPRx(rec.Payload, flow.framer.EffectiveMSS())
			}
			select {
			case c.rxCh <- rxPacket{data: rec.Payload, addr: remoteAddr}:
			default:
				// Queue full: drop datagram cleanly (UDP PacketConn semantics) so RX never stalls.
			}
		}
	}
}

func (c *StealthPacketConn) dispatchDatagram(remote netip.AddrPort, payload []byte) {
	c.dgramHandlerMu.RLock()
	h := c.dgramHandler
	c.dgramHandlerMu.RUnlock()
	if h != nil {
		h(remote, payload)
		return
	}
	select {
	case c.dgramRxCh <- dgramRxPacket{data: payload, remote: remote}:
	default:
		// Unreliable datagram semantics: drop cleanly on queue overflow.
	}
}

func (c *StealthPacketConn) sendProbe(flow *dataFlow, req ProbeRequest) {
	flow.txMu.Lock()
	if flow.closed.Load() || flow.framer == nil {
		flow.txMu.Unlock()
		return
	}
	wireRec, _, err := flow.framer.SealProbe(req.Payload[:], req.TargetWireSize)
	if err != nil {
		flow.txMu.Unlock()
		return
	}
	seg := flow.tcb.BuildDataSegment(wireRec, true)
	seg = c.applyDataFlags(flow, seg)
	flow.ackPending.Store(false)
	err = c.transport.Send(seg)
	flow.txMu.Unlock()
	if err == nil {
		c.txWireBytes.Add(uint64(len(wireRec)))
	}
}

func (c *StealthPacketConn) sendProbeAck(flow *dataFlow, payload []byte) {
	flow.txMu.Lock()
	if flow.closed.Load() || flow.framer == nil {
		flow.txMu.Unlock()
		return
	}
	wireRec, _, err := flow.framer.SealProbeAck(payload)
	if err != nil {
		flow.txMu.Unlock()
		return
	}
	seg := flow.tcb.BuildDataSegment(wireRec, true)
	seg = c.applyDataFlags(flow, seg)
	flow.ackPending.Store(false)
	err = c.transport.Send(seg)
	flow.txMu.Unlock()
	if err == nil {
		c.txWireBytes.Add(uint64(len(wireRec)))
	}
}

func (c *StealthPacketConn) flowMaxPayload(f *dataFlow) int {
	if f == nil || f.framer == nil {
		return 0
	}
	framerMax := f.framer.MaxPayloadSize()
	if f.plpmtud != nil && f.plpmtud.Enabled() {
		if cur := f.plpmtud.CurrentPayloadMTU(); cur > 0 && cur < framerMax {
			return cur
		}
	}
	return framerMax
}

// Close gracefully sends FIN+ACK on all active flows and closes the underlying RawTransport.
func (c *StealthPacketConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		flows := make([]*dataFlow, 0, len(c.flows))
		for _, f := range c.flows {
			flows = append(flows, f)
		}
		handshakes := make([]*tcpstate.HandshakeConn, 0, len(c.handshakes))
		for _, h := range c.handshakes {
			handshakes = append(handshakes, h)
		}
		c.flows = make(map[tcpstate.FlowKey]*dataFlow)
		c.flowsByRemote = make(map[netip.AddrPort]*dataFlow)
		c.handshakes = make(map[tcpstate.FlowKey]*tcpstate.HandshakeConn)
		c.mu.Unlock()

		for _, f := range flows {
			f.txMu.Lock()
			if !f.closed.Swap(true) {
				fin := f.tcb.BuildFIN()
				_ = c.transport.Send(fin)
			}
			f.txMu.Unlock()
		}
		for _, h := range handshakes {
			_ = h.Close()
		}

		c.cancel()
		closeErr = c.transport.Close()
		c.wg.Wait()
	})
	return closeErr
}

// LocalAddr implements net.PacketConn.LocalAddr and always returns a valid non-nil *net.UDPAddr.
func (c *StealthPacketConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(c.localAddr)
}

func (c *StealthPacketConn) bumpDeadlineLocked() {
	close(c.dlCh)
	c.dlCh = make(chan struct{})
}

// SetDeadline implements net.PacketConn.SetDeadline.
func (c *StealthPacketConn) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.bumpDeadlineLocked()
	c.dlMu.Unlock()
	return nil
}

// SetReadDeadline implements net.PacketConn.SetReadDeadline.
func (c *StealthPacketConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	c.bumpDeadlineLocked()
	c.dlMu.Unlock()
	return nil
}

// SetWriteDeadline implements net.PacketConn.SetWriteDeadline.
func (c *StealthPacketConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.writeDeadline = t
	c.bumpDeadlineLocked()
	c.dlMu.Unlock()
	return nil
}

// SetDSCP satisfies kcp-go's optional DSCP interface while preserving DSCP=0 stealth fidelity.
func (c *StealthPacketConn) SetDSCP(_ int) error {
	return nil
}

// ActiveFlowCount returns the number of established authenticated Data Mode flows.
func (c *StealthPacketConn) ActiveFlowCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.flows)
}

// MaxKCPPayload returns the maximum single-segment KCP payload size for the active flow to remote.
func (c *StealthPacketConn) MaxKCPPayload(remote netip.AddrPort) int {
	rem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.mu.RLock()
	f := c.flowsByRemote[rem]
	c.mu.RUnlock()
	return c.flowMaxPayload(f)
}

// ActiveCipher returns the active Data Mode AEAD cipher ("aes128gcm" or "chacha20poly1305").
func (c *StealthPacketConn) ActiveCipher() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastCipher
}

// FlowCipher returns the Data Mode AEAD cipher for the active flow serving remote.
func (c *StealthPacketConn) FlowCipher(remote netip.AddrPort) string {
	rem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.mu.RLock()
	f := c.flowsByRemote[rem]
	c.mu.RUnlock()
	if f == nil {
		return ""
	}
	return f.cipher
}

// WireStats returns aggregated real-time wire telemetry for this StealthPacketConn.
func (c *StealthPacketConn) WireStats() WireStats {
	paced := c.closedPacedPackets.Load()
	c.mu.RLock()
	for _, f := range c.flows {
		if f.pacer != nil {
			paced += f.pacer.Stats().PacedPackets
		}
	}
	c.mu.RUnlock()
	return WireStats{
		TxWireBytes:      c.txWireBytes.Load(),
		PacedPackets:     paced,
		UDPBypassPackets: c.udpBypassTxPackets.Load() + c.udpBypassRxPackets.Load(),
		CoalescedRecords: c.coalescedRecords.Load(),
		BatchedSendCalls: c.batchedSendCalls.Load(),
		BatchedSegments:  c.batchedSegments.Load(),
	}
}

// FlowPLPMTUD returns the PLPMTUD controller for remote (nil if disabled or flow absent).
func (c *StealthPacketConn) FlowPLPMTUD(remote netip.AddrPort) *PLPMTUD {
	rem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.mu.RLock()
	f := c.flowsByRemote[rem]
	c.mu.RUnlock()
	if f == nil {
		return nil
	}
	return f.plpmtud
}

// FlowPacer returns the Pacer controller for remote (nil if disabled or flow absent).
func (c *StealthPacketConn) FlowPacer(remote netip.AddrPort) *Pacer {
	rem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.mu.RLock()
	f := c.flowsByRemote[rem]
	c.mu.RUnlock()
	if f == nil {
		return nil
	}
	return f.pacer
}

// FlowLocalAddr returns the exact local IP:port of the active flow serving remote
// (so dual-stack Kharej status reporting shows IPv4 local_addr for IPv4 flows and IPv6 for IPv6 flows).
func (c *StealthPacketConn) FlowLocalAddr(remote netip.AddrPort) (netip.AddrPort, bool) {
	rem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.mu.RLock()
	f := c.flowsByRemote[rem]
	c.mu.RUnlock()
	if f == nil || !f.key.Local.IsValid() {
		return netip.AddrPort{}, false
	}
	return f.key.Local, true
}

// FlowLastRxAt returns the timestamp of the most recent AEAD-authenticated RX record
// received on the active flow for remote (including KCP ACKs during unidirectional uploads).
func (c *StealthPacketConn) FlowLastRxAt(remote netip.AddrPort) time.Time {
	rem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.mu.RLock()
	f := c.flowsByRemote[rem]
	c.mu.RUnlock()
	if f == nil {
		return time.Time{}
	}
	ns := f.lastRxNs.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// ActiveStealthMode returns the active stealth wire mode ("tls13_real" or "stateless_psk")
// for this StealthPacketConn. On a Kharej server running in "auto" mode, it reflects the
// mode of the most recently established flow (defaulting to "tls13_real" before any flow).
func (c *StealthPacketConn) ActiveStealthMode() string {
	if !c.isServer {
		return c.activeStealthMode
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lastFlowMode != "" {
		return c.lastFlowMode
	}
	return c.activeStealthMode
}

// FlowStealthMode returns the stealth wire mode ("tls13_real" or "stateless_psk")
// for the active flow serving remote, or empty string if no flow exists.
func (c *StealthPacketConn) FlowStealthMode(remote netip.AddrPort) string {
	rem := netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	c.mu.RLock()
	f := c.flowsByRemote[rem]
	c.mu.RUnlock()
	if f == nil {
		return ""
	}
	return f.stealthMode
}

// ActiveDesyncStrategy returns the active raw-packet desync strategy ("none", "split_disorder",
// "ttl_poison", or "custom_flags") used by this StealthPacketConn.
func (c *StealthPacketConn) ActiveDesyncStrategy() string {
	if c.activeDesyncStrategy == "" {
		return desync.StrategyNone
	}
	return c.activeDesyncStrategy
}

func (c *StealthPacketConn) sendHandshakeSegment(seg tcpstate.Segment) error {
	if c.desyncStrategy == nil {
		return c.transport.Send(seg)
	}
	segs := c.desyncStrategy.TransformHandshake(seg)
	if len(segs) == 1 {
		return c.transport.Send(segs[0])
	}
	if bt, ok := c.transport.(BatchRawTransport); ok && len(segs) > 1 {
		return bt.SendBatch(segs)
	}
	for _, s := range segs {
		if err := c.transport.Send(s); err != nil {
			return err
		}
	}
	return nil
}

func (c *StealthPacketConn) applyDataFlags(flow *dataFlow, seg tcpstate.Segment) tcpstate.Segment {
	if c.dataDesync != nil {
		return c.dataDesync.TransformData(seg)
	}
	if flow != nil && flow.hasCustomReplyFlags && len(seg.Payload) > 0 && !seg.Flags.SYN && !seg.Flags.RST {
		seg.Flags = flow.customReplyFlags
	}
	return seg
}
