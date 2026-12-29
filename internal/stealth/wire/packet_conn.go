package wire

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/record"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
)

const (
	defaultRxQueueLen              = 2048
	defaultHandshakeTimeout        = 15 * time.Second
	defaultAutoTLSHandshakeTimeout = 4500 * time.Millisecond
	defaultStatelessRetryInterval  = 120 * time.Millisecond
	defaultMaxPendingFlows         = 256
	defaultMaxActiveFlows          = 1024
	defaultServerFlowIdleTimeout   = 60 * time.Minute
	defaultDelayedAckInterval      = 20 * time.Millisecond
)

var (
	ErrNoActiveFlow = errors.New("wire: no established stealth flow for destination")
	ErrConnClosed   = errors.New("wire: stealth PacketConn closed")
)

// TransportFactory creates a fresh RawTransport bound to a new ephemeral local port.
type TransportFactory func() (RawTransport, error)

// ClientConnOptions configures a role="iran" StealthPacketConn session.
type ClientConnOptions struct {
	RemoteAddr              netip.AddrPort
	IfaceMTU                int
	StealthMode             string // "tls13_real" (default), "stateless_psk", or "auto"
	TLS                     tls13.ClientOptions
	HandshakeOpts           tcpstate.HandshakeConnOptions
	HandshakeTimeout        time.Duration
	AutoTLSHandshakeTimeout time.Duration // Bounded TLS 1.3 timeout in "auto" mode (default 4.5s)
	StatelessRetryInterval  time.Duration // Initial retransmit interval for 0-RTT init packet (default 120ms)
	InitialPadPackets       int
	PadMinBytes             int
	PadMaxBytes             int
}

// ServerConnOptions configures a role="kharej" StealthPacketConn listener.
type ServerConnOptions struct {
	IfaceMTU              int
	StealthMode           string // "tls13_real" (default), "stateless_psk", or "auto"
	TLS                   tls13.ServerOptions
	HandshakeOpts         tcpstate.HandshakeConnOptions
	HandshakeTimeout      time.Duration
	MaxPendingFlows       int
	MaxActiveFlows        int           // Maximum concurrent active flows on Kharej (default 1024)
	ServerFlowIdleTimeout time.Duration // Idle eviction timeout for zombie Kharej flows (default 60m)
	InitialPadPackets     int
	PadMinBytes           int
	PadMaxBytes           int
}

type rxPacket struct {
	data []byte
	addr *net.UDPAddr
}

type dataFlow struct {
	key         tcpstate.FlowKey
	stealthMode string
	txMu        sync.Mutex // Serializes framer.Seal + tcb.BuildDataSegment + transport.Send
	tcb         *tcpstate.TCB
	framer      *record.Framer
	deframer    *record.Deframer
	createdNs   int64        // UnixNano when flow was created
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

	serverOpts        ServerConnOptions
	serverMode        string
	activeStealthMode string
	initPad           int
	padMin            int
	padMax            int
	ifaceMTU          int

	mu            sync.RWMutex
	handshakes    map[tcpstate.FlowKey]*tcpstate.HandshakeConn
	flows         map[tcpstate.FlowKey]*dataFlow
	flowsByRemote map[netip.AddrPort]*dataFlow
	lastFlowMode  string

	rxCh      chan rxPacket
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

// DialAutoStealthPacketConn dials an Iran-side StealthPacketConn using newTransport to open
// a fresh ephemeral-port RawTransport per attempt:
//   - "tls13_real": single Shadow TCP + uTLS 1.3 handshake.
//   - "stateless_psk": single zero-SYN 0-RTT stateless_psk session.
//   - "auto": attempts tls13_real first with a bounded handshake timeout (default 4.5s);
//     if SYN or ClientHello times out or is reset (blocked by censorship), closes the
//     first transport, opens a fresh ephemeral port, and falls back to stateless_psk.
func DialAutoStealthPacketConn(ctx context.Context, newTransport TransportFactory, opts ClientConnOptions) (*StealthPacketConn, error) {
	if newTransport == nil {
		return nil, errors.New("wire: nil TransportFactory")
	}
	mode, err := normalizeStealthMode(opts.StealthMode)
	if err != nil {
		return nil, err
	}

	if mode == irconfig.StealthModeTLS13Real || mode == irconfig.StealthModeStatelessPSK {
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

	// mode == "auto": try tls13_real first with bounded handshake timeout.
	tlsTO := opts.AutoTLSHandshakeTimeout
	if tlsTO <= 0 {
		tlsTO = defaultAutoTLSHandshakeTimeout
	}
	if opts.HandshakeTimeout > 0 && opts.HandshakeTimeout < tlsTO {
		tlsTO = opts.HandshakeTimeout
	}

	tr1, err := newTransport()
	if err != nil {
		return nil, err
	}

	tlsCtx, tlsCancel := context.WithTimeout(ctx, tlsTO)
	tlsOpts := opts
	tlsOpts.StealthMode = irconfig.StealthModeTLS13Real
	tlsOpts.HandshakeTimeout = tlsTO
	conn, tlsErr := DialStealthPacketConn(tlsCtx, tr1, tlsOpts)
	tlsCtxErr := tlsCtx.Err()
	tlsCancel()
	if tlsErr == nil {
		return conn, nil
	}
	_ = tr1.Close()

	// Do not fall back if the parent caller cancelled or the failure is a local config error.
	if ctx.Err() != nil || !shouldFallbackToStateless(tlsErr, tlsCtxErr) {
		return nil, tlsErr
	}

	// Fallback to hardened zero-SYN stateless_psk on a fresh ephemeral port.
	tr2, err := newTransport()
	if err != nil {
		return nil, fmt.Errorf("wire: open fallback stateless transport after tls13 failure (%v): %w", tlsErr, err)
	}
	statelessOpts := opts
	statelessOpts.StealthMode = irconfig.StealthModeStatelessPSK
	conn, statelessErr := DialStealthPacketConn(ctx, tr2, statelessOpts)
	if statelessErr != nil {
		_ = tr2.Close()
		return nil, fmt.Errorf("wire: auto fallback to stateless_psk failed (tls13: %v): %w", tlsErr, statelessErr)
	}
	return conn, nil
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

	connCtx, cancel := context.WithCancel(context.Background())
	c := &StealthPacketConn{
		transport:         transport,
		isServer:          false,
		localAddr:         netip.AddrPortFrom(localAP.Addr().Unmap(), localAP.Port()),
		activeStealthMode: irconfig.StealthModeTLS13Real,
		initPad:           opts.InitialPadPackets,
		padMin:            opts.PadMinBytes,
		padMax:            opts.PadMaxBytes,
		ifaceMTU:          opts.IfaceMTU,
		handshakes:        make(map[tcpstate.FlowKey]*tcpstate.HandshakeConn),
		flows:             make(map[tcpstate.FlowKey]*dataFlow),
		flowsByRemote:     make(map[netip.AddrPort]*dataFlow),
		rxCh:              make(chan rxPacket, defaultRxQueueLen),
		ackWakeCh:         make(chan struct{}, 1),
		dlCh:              make(chan struct{}),
		ctx:               connCtx,
		cancel:            cancel,
	}

	key := tcpstate.NewFlowKey(c.localAddr, remAP)
	tcb := tcpstate.NewTCB(key, tcpstate.TCBOptions{IfaceMTU: opts.IfaceMTU})
	hsConn := tcpstate.NewHandshakeConn(tcb, transport.Send, opts.HandshakeOpts)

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
		return nil, fmt.Errorf("wire: dial shadow TCP handshake: %w", err)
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
	flow, err := c.newDataFlow(snap, irconfig.StealthModeTLS13Real, keys.ClientToServer, record.DirClientToServer, keys.ServerToClient, record.DirServerToClient)
	if err != nil {
		c.mu.Unlock()
		_ = c.Close()
		return nil, err
	}
	delete(c.handshakes, key)
	c.flows[key] = flow
	c.flowsByRemote[key.Remote] = flow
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

	initPayload, clientPriv, err := tls13.EncodeStatelessInit(opts.TLS.PSK, nowFn())
	if err != nil {
		return nil, fmt.Errorf("wire: encode stateless_psk init: %w", err)
	}

	connCtx, cancel := context.WithCancel(context.Background())
	c := &StealthPacketConn{
		transport:         transport,
		isServer:          false,
		localAddr:         netip.AddrPortFrom(localAP.Addr().Unmap(), localAP.Port()),
		activeStealthMode: irconfig.StealthModeStatelessPSK,
		initPad:           opts.InitialPadPackets,
		padMin:            opts.PadMinBytes,
		padMax:            opts.PadMaxBytes,
		ifaceMTU:          opts.IfaceMTU,
		handshakes:        make(map[tcpstate.FlowKey]*tcpstate.HandshakeConn),
		flows:             make(map[tcpstate.FlowKey]*dataFlow),
		flowsByRemote:     make(map[netip.AddrPort]*dataFlow),
		rxCh:              make(chan rxPacket, defaultRxQueueLen),
		ackWakeCh:         make(chan struct{}, 1),
		dlCh:              make(chan struct{}),
		ctx:               connCtx,
		cancel:            cancel,
	}

	key := tcpstate.NewFlowKey(c.localAddr, remAP)
	tcb := tcpstate.NewStatelessEstablishedTCB(key, tcpstate.TCBOptions{IfaceMTU: opts.IfaceMTU})
	initSeg := tcb.BuildDataSegment(initPayload, true)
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

	connCtx, cancel := context.WithCancel(context.Background())
	c := &StealthPacketConn{
		transport:         transport,
		isServer:          true,
		localAddr:         netip.AddrPortFrom(localAP.Addr().Unmap(), localAP.Port()),
		serverOpts:        opts,
		serverMode:        mode,
		activeStealthMode: defaultActiveMode,
		initPad:           opts.InitialPadPackets,
		padMin:            opts.PadMinBytes,
		padMax:            opts.PadMaxBytes,
		ifaceMTU:          opts.IfaceMTU,
		handshakes:        make(map[tcpstate.FlowKey]*tcpstate.HandshakeConn),
		flows:             make(map[tcpstate.FlowKey]*dataFlow),
		flowsByRemote:     make(map[netip.AddrPort]*dataFlow),
		rxCh:              make(chan rxPacket, defaultRxQueueLen),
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
	txKey [32]byte,
	txDir byte,
	rxKey [32]byte,
	rxDir byte,
) (*dataFlow, error) {
	tcb := tcpstate.NewTCBFromSnapshot(snap, nil)
	return c.newDataFlowFromTCB(tcb, stealthMode, txKey, txDir, rxKey, rxDir)
}

func (c *StealthPacketConn) newDataFlowFromTCB(
	tcb *tcpstate.TCB,
	stealthMode string,
	txKey [32]byte,
	txDir byte,
	rxKey [32]byte,
	rxDir byte,
) (*dataFlow, error) {
	framer, err := record.NewFramer(record.FramerOptions{
		Key:               txKey,
		Direction:         txDir,
		InitialSeq:        tcb.SndNxt(),
		EffectiveMSS:      tcb.EffectivePayloadMSS(),
		InitialPadPackets: c.initPad,
		PadMinBytes:       c.padMin,
		PadMaxBytes:       c.padMax,
	})
	if err != nil {
		return nil, err
	}
	deframer, err := record.NewDeframer(record.DeframerOptions{
		Key:        rxKey,
		Direction:  rxDir,
		InitialSeq: tcb.RcvNxt(),
	})
	if err != nil {
		return nil, err
	}
	return &dataFlow{
		key:         tcb.Key(),
		stealthMode: stealthMode,
		tcb:         tcb,
		framer:      framer,
		deframer:    deframer,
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
		if seg.Flags.PSH && seg.Flags.ACK && !seg.Flags.SYN && !seg.Flags.FIN && !seg.Flags.RST &&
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
	clientPub, consumed, ok := tls13.VerifyStatelessInit(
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

	confirmPayload, keys, err := tls13.EncodeStatelessConfirm(c.serverOpts.TLS.PSK, clientPub)
	if err != nil {
		return
	}

	tcb := tcpstate.NewStatelessEstablishedServerTCB(key, seg, uint32(consumed), tcpstate.TCBOptions{IfaceMTU: c.ifaceMTU})
	confirmSeg := tcb.BuildDataSegment(confirmPayload, true)
	confirmSeq := confirmSeg.Seq

	flow, err := c.newDataFlowFromTCB(
		tcb,
		irconfig.StealthModeStatelessPSK,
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

		flow, err := c.newDataFlow(snap, irconfig.StealthModeTLS13Real, res.Keys.ServerToClient, record.DirServerToClient, res.Keys.ClientToServer, record.DirClientToServer)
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
			Key:               keys.ClientToServer,
			Direction:         record.DirClientToServer,
			InitialSeq:        flow.tcb.SndNxt(),
			EffectiveMSS:      flow.tcb.EffectivePayloadMSS(),
			InitialPadPackets: c.initPad,
			PadMinBytes:       c.padMin,
			PadMaxBytes:       c.padMax,
		})
		if err != nil {
			flow.txMu.Unlock()
			return
		}
		deframer, err := record.NewDeframer(record.DeframerOptions{
			Key:        keys.ServerToClient,
			Direction:  record.DirServerToClient,
			InitialSeq: confirmEndSeq,
		})
		if err != nil {
			flow.txMu.Unlock()
			return
		}
		flow.framer = framer
		flow.deframer = deframer
		flow.statelessConfirmEnd = confirmEndSeq
		flow.hasConfirmEnd = true
		flow.statelessPriv = nil
		clear(flow.statelessPSK)
		flow.statelessPSK = nil
		flow.awaitingConfirm.Store(false)
		flow.lastRxNs.Store(time.Now().UnixNano())
		flow.txMu.Unlock()

		flow.markReady()

		// If GRO coalesced Data Mode records immediately behind the confirm record, decode them now.
		if len(seg.Payload) > consumed {
			tailPayload := seg.Payload[consumed:]
			beforeDecoded := flow.deframer.Stats().RecordsDecoded
			pkts := flow.deframer.Feed(confirmEndSeq, tailPayload)
			afterDecoded := flow.deframer.Stats().RecordsDecoded
			if afterDecoded > beforeDecoded {
				flow.lastRxNs.Store(time.Now().UnixNano())
			}
			if len(pkts) > 0 {
				flow.hasDataRx.Store(true)
			}
			remoteAddr := flow.key.RemoteUDPAddr()
			for _, pkt := range pkts {
				select {
				case c.rxCh <- rxPacket{data: pkt, addr: remoteAddr}:
				default:
				}
			}
		}

		if shouldAck {
			c.scheduleAck(flow)
		}
		return
	}

	shouldAck, isOldRetransmit := flow.tcb.OnDataModeSegment(seg)

	segEnd := seg.Seq + uint32(len(seg.Payload))
	isDuplicateConfirm := flow.hasConfirmEnd && tcpstate.SeqBeforeOrEqual(segEnd, flow.statelessConfirmEnd)

	if len(seg.Payload) > 0 && !isOldRetransmit && !isDuplicateConfirm {
		beforeDecoded := flow.deframer.Stats().RecordsDecoded
		pkts := flow.deframer.Feed(seg.Seq, seg.Payload)
		afterDecoded := flow.deframer.Stats().RecordsDecoded
		if afterDecoded > beforeDecoded {
			flow.lastRxNs.Store(time.Now().UnixNano())
			flow.markReady()
		}
		if len(pkts) > 0 {
			flow.hasDataRx.Store(true)
		}
		remoteAddr := flow.key.RemoteUDPAddr()
		for _, pkt := range pkts {
			select {
			case c.rxCh <- rxPacket{data: pkt, addr: remoteAddr}:
			default:
				// Queue full: drop datagram cleanly (UDP PacketConn semantics) so RX never stalls.
			}
		}
	}

	if seg.Flags.FIN {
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

	flow.txMu.Lock()
	defer flow.txMu.Unlock()
	if flow.closed.Load() || flow.framer == nil {
		return 0, ErrConnClosed
	}

	wireRec, _, err := flow.framer.Seal(p)
	if err != nil {
		return 0, err
	}
	seg := flow.tcb.BuildDataSegment(wireRec, true)
	flow.ackPending.Store(false)
	if err := c.transport.Send(seg); err != nil {
		return 0, err
	}
	return len(p), nil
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
	if f == nil || f.framer == nil {
		return 0
	}
	return f.framer.MaxPayloadSize()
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
