package pool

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

	kcp "github.com/xtaci/kcp-go/v5"

	"paqet/internal/bpf"
	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/protocol"
	"paqet/internal/stealth/tls13"
	"paqet/internal/stealth/wire"
	"paqet/internal/transport/irproto"
)

const (
	defaultServerDialTimeout       = 10 * time.Second
	defaultServerHeaderReadTimeout = 10 * time.Second
	defaultServerHalfCloseTimeout  = 5 * time.Second
	defaultServerUDPIdleTimeout    = 60 * time.Second
	defaultServerReapInterval      = 2 * time.Second
	maxUDPDatagramSize             = 65535
)

// ServerOptions configures Kharej ServerRunner timeouts and intervals.
type ServerOptions struct {
	IfaceMTU            int
	DialTimeout         time.Duration
	HeaderReadTimeout   time.Duration
	HalfCloseTimeout    time.Duration
	UDPIdleTimeout      time.Duration
	SessionReapInterval time.Duration
	HandshakeTimeout    time.Duration
}

// ServerStats exposes Kharej ServerRunner runtime metrics.
type ServerStats struct {
	Engine            string
	ActiveSessions    int
	ActiveStealthMode string
	ActiveMTU         int
	ActiveStreams     int64
	TotalStreams      uint64
	RejectedTargets   uint64
	TxWireBytes       uint64
	TxPayloadBytes    uint64
	WireOverheadRatio float64
	PacedPackets      uint64
	UDPBypassPackets  uint64
	BtlBwMbps         float64
	SRTTMs            float64
	LossRate          float64
	FECRatio          float64
	RetransmitRate    float64
	ActivePaths       int
	PathStats         []PathStats
	Sessions          []SessionStats
}

type serverDatagramKey struct {
	remote netip.AddrPort
	flowID uint32
}

type serverUDPDatagramFlow struct {
	key          serverDatagramKey
	udpConn      net.Conn
	lastActivity atomic.Int64
}

// ServerRunner accepts KCP (BlockCrypt=nil) + smux v2 sessions over a Phase 2
// wire.StealthPacketConn and relays PPING, fail-closed PTCP (with half-close
// propagation), and fail-closed PUDP (2-byte big-endian length-prefixed datagrams).
type ServerRunner struct {
	cfg     *irconfig.Config
	params  irconfig.KCPParams
	pktConn net.PacketConn
	opts    ServerOptions

	mu         sync.Mutex
	irListener *irproto.Listener
	listener   *kcp.Listener
	sessions   map[string]*StealthSession
	started    bool

	dgramMu    sync.RWMutex
	dgramFlows map[serverDatagramKey]*serverUDPDatagramFlow

	sessSeq              atomic.Uint64
	activeStreams        atomic.Int64
	totalStreams         atomic.Uint64
	rejectedTargets      atomic.Uint64
	closedTxPayloadBytes atomic.Uint64

	closed    atomic.Bool
	closeOnce sync.Once
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// NewServerRunner wraps pktConn (typically *wire.StealthPacketConn) in a Kharej ServerRunner.
func NewServerRunner(cfg *irconfig.Config, pktConn net.PacketConn, opts ServerOptions) (*ServerRunner, error) {
	if cfg == nil {
		return nil, errors.New("pool: nil server config")
	}
	if pktConn == nil {
		return nil, errors.New("pool: nil server PacketConn")
	}
	params, err := cfg.Transport.ResolveKCPParams()
	if err != nil {
		return nil, fmt.Errorf("pool: resolve server KCP params: %w", err)
	}

	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultServerDialTimeout
	}
	if opts.HeaderReadTimeout <= 0 {
		opts.HeaderReadTimeout = defaultServerHeaderReadTimeout
	}
	if opts.HalfCloseTimeout <= 0 {
		opts.HalfCloseTimeout = defaultServerHalfCloseTimeout
	}
	if opts.UDPIdleTimeout <= 0 {
		opts.UDPIdleTimeout = defaultServerUDPIdleTimeout
	}
	if opts.SessionReapInterval <= 0 {
		opts.SessionReapInterval = defaultServerReapInterval
	}

	return &ServerRunner{
		cfg:        cfg,
		params:     params,
		pktConn:    pktConn,
		opts:       opts,
		sessions:   make(map[string]*StealthSession),
		dgramFlows: make(map[serverDatagramKey]*serverUDPDatagramFlow),
	}, nil
}

// NewPcapServerRunner is the Linux production factory creating a libpcap RawTransport,
// hot-reloading tls13.CertReloader, wire.NewServerStealthPacketConn, and ServerRunner.
func NewPcapServerRunner(
	cfg *irconfig.Config,
	initialSnap netdisc.LinkSnapshot,
	snapUpdates <-chan netdisc.LinkSnapshot,
	opts ServerOptions,
) (*ServerRunner, error) {
	if cfg == nil {
		return nil, errors.New("pool: nil server config")
	}
	psk, err := cfg.Stealth.DecodePSK()
	if err != nil {
		return nil, fmt.Errorf("pool: decode server psk: %w", err)
	}
	var reloader *tls13.CertReloader
	if cfg.Stealth.Mode != irconfig.StealthModeStatelessPSK || (cfg.Stealth.CertFile != "" && cfg.Stealth.KeyFile != "") {
		reloader, err = tls13.NewCertReloader(cfg.Stealth.CertFile, cfg.Stealth.KeyFile, time.Second)
		if err != nil {
			return nil, fmt.Errorf("pool: init cert reloader: %w", err)
		}
	}

	transport, err := wire.NewPcapTransport(wire.PcapTransportOptions{
		InitialSnapshot: initialSnap,
		SnapshotUpdates: snapUpdates,
		FilterOptions:   bpf.FromConfig(cfg),
		LocalPort:       cfg.Network.TunnelPort,
		PreferIPv6:      cfg.Network.PreferIPv6Enabled(),
	})
	if err != nil {
		return nil, fmt.Errorf("pool: open server pcap transport: %w", err)
	}

	replayWindow := time.Duration(cfg.Stealth.ReplayWindowSec) * time.Second
	if replayWindow <= 0 {
		replayWindow = tls13.DefaultReplayWindow
	}

	params, err := cfg.Transport.ResolveKCPParams()
	if err != nil {
		_ = transport.Close()
		return nil, fmt.Errorf("pool: resolve server KCP params: %w", err)
	}

	pktConn, err := wire.NewServerStealthPacketConn(transport, wire.ServerConnOptions{
		IfaceMTU:    opts.IfaceMTU,
		BaseMTUIPv4: cfg.Network.MTUIPv4,
		BaseMTUIPv6: cfg.Network.MTUIPv6,
		StealthMode: cfg.Stealth.Mode,
		Profile:     cfg.Transport.Profile,
		TLS: tls13.ServerOptions{
			PSK:          psk,
			Cipher:       cfg.Stealth.EffectiveCipher(),
			ReplayWindow: replayWindow,
			ReplayCache:  tls13.NewReplayCache(0),
			CertReloader: reloader,
			FallbackAddr: cfg.Stealth.FallbackAddr,
		},
		HandshakeTimeout:    opts.HandshakeTimeout,
		InitialPadPackets:   cfg.Stealth.InitialPadPacketsCount(),
		PadMinBytes:         cfg.Stealth.PadMinBytes,
		PadMaxBytes:         cfg.Stealth.PadMaxBytes,
		RecordCoalesce:      cfg.Stealth.EffectiveRecordCoalesce(),
		CoalesceMaxSegments: cfg.Stealth.EffectiveCoalesceMaxSegments(),
		ControlPadMaxBytes:  cfg.Stealth.EffectiveControlPadMaxBytes(),
		Pacing:              BuildPacerOptions(cfg, params),
		PLPMTUD:             BuildPLPMTUDOptions(cfg),
		Desync:              BuildDesyncConfig(cfg, ""),
	})
	if err != nil {
		_ = transport.Close()
		return nil, fmt.Errorf("pool: init server stealth PacketConn: %w", err)
	}

	runner, err := NewServerRunner(cfg, pktConn, opts)
	if err != nil {
		_ = pktConn.Close()
		return nil, err
	}
	return runner, nil
}

// Start launches the transport listener accept loop (v2 irproto default, or legacy_kcp)
// and dead-flow session reaper.
func (r *ServerRunner) Start(ctx context.Context) error {
	if r.closed.Load() {
		return ErrPoolClosed
	}

	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}

	engine := r.cfg.Transport.EffectiveEngine()
	var (
		irLn *irproto.Listener
		ln   *kcp.Listener
		err  error
	)
	if engine == irconfig.EngineV2 {
		defaultMTU := r.cfg.Network.MTUIPv4
		if defaultMTU <= 0 {
			defaultMTU = irconfig.DefaultMTUIPv4
		}
		irLn, err = irproto.Listen(r.pktConn, BuildIRProtoConfig(r.cfg, defaultMTU))
		if err != nil {
			r.mu.Unlock()
			return fmt.Errorf("pool: irproto.Listen: %w", err)
		}
		r.irListener = irLn
	} else {
		// CRITICAL: BlockCrypt MUST be nil (Phase 2 TLS 1.3 AEAD handles encryption).
		ln, err = kcp.ServeConn(nil, r.params.DataShards, r.params.ParityShards, r.pktConn)
		if err != nil {
			r.mu.Unlock()
			return fmt.Errorf("pool: kcp.ServeConn: %w", err)
		}
		r.listener = ln
	}
	r.started = true
	r.ctx, r.cancel = context.WithCancel(ctx)
	runCtx := r.ctx
	r.mu.Unlock()

	if dp, ok := r.pktConn.(DatagramPacketConn); ok {
		dp.SetDatagramHandler(r.handleIncomingDatagram)
	}
	if mr, ok := r.pktConn.(MTUChangeRegistrar); ok {
		mr.SetMTUChangeHandler(r.handleFlowMTUChange)
	}

	r.wg.Add(2)
	if irLn != nil {
		go r.acceptIRProtoLoop(runCtx, irLn)
	} else {
		go r.acceptLoop(runCtx, ln)
	}
	go r.reapLoop(runCtx)
	return nil
}

// Close gracefully shuts down the transport listener, all active sessions,
// and the underlying StealthPacketConn (transmitting FIN+ACK on active flows).
func (r *ServerRunner) Close() error {
	var firstErr error
	r.closeOnce.Do(func() {
		r.closed.Store(true)

		r.mu.Lock()
		cancel := r.cancel
		irLn := r.irListener
		ln := r.listener
		sessions := make([]*StealthSession, 0, len(r.sessions))
		for _, s := range r.sessions {
			sessions = append(sessions, s)
		}
		r.sessions = make(map[string]*StealthSession)
		r.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if irLn != nil {
			_ = irLn.Close()
		}
		if ln != nil {
			_ = ln.Close()
		}
		for _, s := range sessions {
			if err := s.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if err := r.pktConn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		r.wg.Wait()
	})
	return firstErr
}

// Stats returns a point-in-time ServerStats snapshot.
func (r *ServerRunner) Stats() ServerStats {
	txPayload := r.closedTxPayloadBytes.Load()
	var (
		btlBwSum     float64
		srttSum      float64
		srttCount    int
		lossSum      float64
		fecSum       float64
		retransSum   float64
		irPacedPkts  uint64
		telemetryCnt int
		activePaths  int
		activeMTU    int
		allPathStats []PathStats
	)

	r.mu.Lock()
	sessStats := make([]SessionStats, 0, len(r.sessions))
	for _, s := range r.sessions {
		st := s.Stats()
		sessStats = append(sessStats, st)
		txPayload += st.BytesTx
		btlBwSum += st.BtlBwMbps
		if st.SRTTMs > 0 {
			srttSum += st.SRTTMs
			srttCount++
		}
		lossSum += st.LossRate
		fecSum += st.FECRatio
		retransSum += st.RetransmitRate
		telemetryCnt++
		activePaths += st.ActivePaths
		if st.ActiveMTU > activeMTU {
			activeMTU = st.ActiveMTU
		}
		if len(st.PathStats) > 0 {
			for _, ps := range st.PathStats {
				if ps.SessionID == "" {
					ps.SessionID = st.ID
				}
				allPathStats = append(allPathStats, ps)
			}
		}
		if s.irConn != nil {
			irPacedPkts += s.irConn.Stats().TxPackets
		}
	}
	r.mu.Unlock()

	var ws wire.WireStats
	if q, ok := r.pktConn.(WireStatsQuerier); ok {
		ws = q.WireStats()
	}
	paced := ws.PacedPackets
	if paced == 0 && irPacedPkts > 0 {
		paced = irPacedPkts
	}
	var ratio float64
	if txPayload > 0 {
		ratio = float64(ws.TxWireBytes) / float64(txPayload)
	}
	var avgSRTT, avgLoss, avgFEC, avgRetrans float64
	if srttCount > 0 {
		avgSRTT = srttSum / float64(srttCount)
	}
	if telemetryCnt > 0 {
		avgLoss = lossSum / float64(telemetryCnt)
		avgFEC = fecSum / float64(telemetryCnt)
		avgRetrans = retransSum / float64(telemetryCnt)
	}

	activeStealth := irconfig.StealthModeTLS13Real
	if r.cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK {
		activeStealth = irconfig.StealthModeStatelessPSK
	} else if q, ok := r.pktConn.(StealthModeQuerier); ok {
		if m := q.ActiveStealthMode(); m != "" {
			activeStealth = m
		}
	}

	if activeMTU == 0 {
		activeMTU = configuredBaseMTU(r.cfg, "")
	}

	return ServerStats{
		Engine:            r.cfg.Transport.EffectiveEngine(),
		ActiveSessions:    len(sessStats),
		ActiveStealthMode: activeStealth,
		ActiveMTU:         activeMTU,
		ActiveStreams:     r.activeStreams.Load(),
		TotalStreams:      r.totalStreams.Load(),
		RejectedTargets:   r.rejectedTargets.Load(),
		TxWireBytes:       ws.TxWireBytes,
		TxPayloadBytes:    txPayload,
		WireOverheadRatio: ratio,
		PacedPackets:      paced,
		UDPBypassPackets:  ws.UDPBypassPackets,
		BtlBwMbps:         btlBwSum,
		SRTTMs:            avgSRTT,
		LossRate:          avgLoss,
		FECRatio:          avgFEC,
		RetransmitRate:    avgRetrans,
		ActivePaths:       activePaths,
		PathStats:         allPathStats,
		Sessions:          sessStats,
	}
}

func (r *ServerRunner) acceptIRProtoLoop(ctx context.Context, ln *irproto.Listener) {
	defer r.wg.Done()
	for {
		irConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || r.closed.Load() {
				return
			}
			continue
		}

		id := fmt.Sprintf("srv-sess-%d", r.sessSeq.Add(1))
		sess, err := newServerIRProtoSession(id, irConn, r.pktConn, r.cfg, r.opts.IfaceMTU)
		if err != nil {
			_ = irConn.Close()
			continue
		}
		sess.SetCallbacks(func(delta int64) {
			r.activeStreams.Add(delta)
		}, nil)

		r.mu.Lock()
		if r.closed.Load() {
			r.mu.Unlock()
			_ = sess.Close()
			return
		}
		r.sessions[id] = sess
		r.mu.Unlock()

		r.wg.Add(1)
		go r.serveSession(ctx, sess)
	}
}

func (r *ServerRunner) acceptLoop(ctx context.Context, ln *kcp.Listener) {
	defer r.wg.Done()
	for {
		kcpSess, err := ln.AcceptKCP()
		if err != nil {
			if ctx.Err() != nil || r.closed.Load() {
				return
			}
			continue
		}

		id := fmt.Sprintf("srv-sess-%d", r.sessSeq.Add(1))
		sess, err := newServerSession(id, kcpSess, r.pktConn, r.cfg, r.params, r.opts.IfaceMTU)
		if err != nil {
			_ = kcpSess.Close()
			continue
		}
		sess.SetCallbacks(func(delta int64) {
			r.activeStreams.Add(delta)
		}, nil)

		r.mu.Lock()
		if r.closed.Load() {
			r.mu.Unlock()
			_ = sess.Close()
			return
		}
		r.sessions[id] = sess
		r.mu.Unlock()

		r.wg.Add(1)
		go r.serveSession(ctx, sess)
	}
}

func (r *ServerRunner) serveSession(ctx context.Context, sess *StealthSession) {
	defer r.wg.Done()
	defer func() {
		r.closedTxPayloadBytes.Add(sess.BytesTx())
		r.mu.Lock()
		delete(r.sessions, sess.ID())
		r.mu.Unlock()
		_ = sess.Close()
	}()

	for {
		stream, err := sess.acceptRawStream()
		if err != nil {
			return
		}
		r.totalStreams.Add(1)
		r.wg.Add(1)
		go r.handleStream(ctx, sess, stream)
	}
}

// reapLoop reclaims accepted server sessions whose underlying Shadow TCP flow
// was already closed via FIN/RST (indicated by StealthPacketConn.MaxKCPPayload == 0).
func (r *ServerRunner) reapLoop(ctx context.Context) {
	defer r.wg.Done()
	querier, ok := r.pktConn.(MaxPayloadQuerier)
	if !ok {
		return
	}

	ticker := time.NewTicker(r.opts.SessionReapInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.mu.Lock()
			var stale []*StealthSession
			for id, sess := range r.sessions {
				rem := sess.RemoteAddrPort()
				primaryGone := rem.IsValid() && querier.MaxKCPPayload(rem) == 0
				hasBackupPath := sess.irConn != nil && sess.irConn.ActivePathCount() > 1
				if sess.IsClosed() || (primaryGone && !hasBackupPath) {
					stale = append(stale, sess)
					delete(r.sessions, id)
				}
			}
			r.mu.Unlock()

			for _, s := range stale {
				_ = s.Close()
			}
		}
	}
}

func (r *ServerRunner) handleStream(ctx context.Context, sess *StealthSession, stream net.Conn) {
	defer r.wg.Done()

	if r.opts.HeaderReadTimeout > 0 {
		_ = stream.SetReadDeadline(time.Now().Add(r.opts.HeaderReadTimeout))
	}
	var hdr protocol.Proto
	if err := hdr.Read(stream); err != nil {
		_ = stream.Close()
		return
	}
	_ = stream.SetReadDeadline(time.Time{})

	switch hdr.Type {
	case protocol.PPING:
		resp := protocol.Proto{Type: protocol.PPONG}
		_ = stream.SetWriteDeadline(time.Now().Add(r.opts.HeaderReadTimeout))
		_ = resp.Write(stream)
		_ = stream.Close()

	case protocol.PTCP:
		if hdr.Addr == nil {
			_ = stream.Close()
			return
		}
		r.handleTCPStream(ctx, sess, stream, hdr.Addr.String())

	case protocol.PUDP:
		if hdr.Addr == nil {
			_ = stream.Close()
			return
		}
		r.handleUDPStream(ctx, sess, stream, hdr.Addr.String())

	case protocol.PUDPDatagram:
		if hdr.Addr == nil || hdr.FlowID == 0 {
			_ = stream.Close()
			return
		}
		r.handleUDPDatagramStream(ctx, sess, stream, hdr.Addr.String(), hdr.FlowID)

	default:
		_ = stream.Close()
	}
}

func (r *ServerRunner) handleFlowMTUChange(remote netip.AddrPort, newPayloadMTU int) {
	r.mu.Lock()
	var targets []*StealthSession
	for _, s := range r.sessions {
		if s.RemoteAddrPort() == remote {
			targets = append(targets, s)
		}
	}
	r.mu.Unlock()
	for _, s := range targets {
		mtu := newPayloadMTU
		// In dual-stack multipath sessions, never let an IPv4 PLPMTUD increase exceed IPv6 MSS headroom (-20B).
		if s.irConn != nil && !remote.Addr().Unmap().Is6() {
			cs := s.irConn.Stats()
			if cs.ActivePaths > 1 {
				for _, ps := range cs.PathStats {
					if ps.Family == irconfig.ModeIPv6 {
						v6Max := mtu - 20
						if v6Max >= minSafeKCPMTU {
							mtu = v6Max
						}
						break
					}
				}
			}
		}
		s.SetKCPMTU(mtu)
	}
}

func (r *ServerRunner) handleIncomingDatagram(remote netip.AddrPort, payload []byte) {
	if len(payload) < DatagramEnvelopeHeaderLen {
		return
	}
	flowID := binary.BigEndian.Uint32(payload[0:4])
	data := payload[4:]

	r.dgramMu.RLock()
	flow := r.dgramFlows[serverDatagramKey{remote: remote, flowID: flowID}]
	r.dgramMu.RUnlock()
	if flow == nil {
		return
	}
	flow.lastActivity.Store(time.Now().UnixNano())
	_, _ = flow.udpConn.Write(data)
}

func (r *ServerRunner) handleUDPDatagramStream(ctx context.Context, sess *StealthSession, rawStream net.Conn, target string, flowID uint32) {
	// CRITICAL FAIL-CLOSED ALLOWLIST CHECK (AUDIT.md #15) — NEVER BYPASS!
	if !r.cfg.IsTargetAllowed(target) {
		r.rejectedTargets.Add(1)
		_ = rawStream.Close()
		return
	}

	dp, ok := r.pktConn.(DatagramPacketConn)
	if !ok {
		_ = rawStream.Close()
		return
	}

	dialer := net.Dialer{Timeout: r.opts.DialTimeout}
	udpConn, err := dialer.DialContext(ctx, "udp", target)
	if err != nil {
		_ = rawStream.Close()
		return
	}
	defer udpConn.Close()

	key := serverDatagramKey{remote: sess.RemoteAddrPort(), flowID: flowID}
	flow := &serverUDPDatagramFlow{
		key:     key,
		udpConn: udpConn,
	}
	flow.lastActivity.Store(time.Now().UnixNano())

	r.dgramMu.Lock()
	if _, exists := r.dgramFlows[key]; exists {
		r.dgramMu.Unlock()
		_ = rawStream.Close()
		return
	}
	r.dgramFlows[key] = flow
	r.dgramMu.Unlock()

	defer func() {
		r.dgramMu.Lock()
		if cur := r.dgramFlows[key]; cur == flow {
			delete(r.dgramFlows, key)
		}
		r.dgramMu.Unlock()
	}()

	ack := protocol.Proto{Type: protocol.PUDPDatagramOK}
	if r.opts.HeaderReadTimeout > 0 {
		_ = rawStream.SetWriteDeadline(time.Now().Add(r.opts.HeaderReadTimeout))
	}
	if err := ack.Write(rawStream); err != nil {
		_ = rawStream.Close()
		return
	}
	_ = rawStream.SetWriteDeadline(time.Time{})

	sess.trackStreamOpen()
	stream := newTrackedStream(rawStream, func() {
		sess.trackStreamClose()
	})
	defer stream.Close()

	done := make(chan struct{})
	closeBoth := func() {
		now := time.Now()
		_ = stream.SetDeadline(now)
		_ = udpConn.SetDeadline(now)
		_ = udpConn.Close()
		_ = stream.Close()
	}

	idleTimeout := r.opts.UDPIdleTimeout
	go func() {
		checkPeriod := idleTimeout / 2
		if checkPeriod <= 0 || checkPeriod > time.Second {
			checkPeriod = time.Second
		}
		if checkPeriod < 10*time.Millisecond {
			checkPeriod = 10 * time.Millisecond
		}
		ticker := time.NewTicker(checkPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				closeBoth()
				return
			case now := <-ticker.C:
				if idleTimeout > 0 {
					last := time.Unix(0, flow.lastActivity.Load())
					if now.Sub(last) >= idleTimeout {
						closeBoth()
						return
					}
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Control stream -> UDP target (handles oversize fallback datagrams & teardown detection).
	go func() {
		defer wg.Done()
		defer closeBoth()
		var hdr [2]byte
		buf := make([]byte, maxUDPDatagramSize)
		for {
			if _, err := io.ReadFull(stream, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			flow.lastActivity.Store(time.Now().UnixNano())
			if n == 0 {
				continue
			}
			if _, err := io.ReadFull(stream, buf[:n]); err != nil {
				return
			}
			flow.lastActivity.Store(time.Now().UnixNano())
			if _, err := udpConn.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	// UDP target -> Client via unreliable FlagDatagram bypass (with oversize fallback on control stream).
	go func() {
		defer wg.Done()
		defer closeBoth()
		envBuf := make([]byte, DatagramEnvelopeHeaderLen+maxUDPDatagramSize)
		binary.BigEndian.PutUint32(envBuf[0:4], flowID)
		frameBuf := make([]byte, 2+maxUDPDatagramSize)
		remoteUDP := sess.remoteUDPAddr
		for {
			n, err := udpConn.Read(envBuf[DatagramEnvelopeHeaderLen:])
			if err != nil {
				return
			}
			if n <= 0 || n > maxUDPDatagramSize {
				continue
			}
			flow.lastActivity.Store(time.Now().UnixNano())
			maxDgram := sess.MaxDatagramPayload()
			if maxDgram > 0 && n <= maxDgram {
				if _, err := dp.WriteDatagramTo(envBuf[:DatagramEnvelopeHeaderLen+n], remoteUDP); err == nil {
					sess.bytesTx.Add(uint64(n))
					continue
				}
			}
			// Fallback to length-prefixed write on the control stream for oversized UDP replies.
			binary.BigEndian.PutUint16(frameBuf[0:2], uint16(n))
			copy(frameBuf[2:], envBuf[DatagramEnvelopeHeaderLen:DatagramEnvelopeHeaderLen+n])
			if err := writeFull(stream, frameBuf[:2+n]); err != nil {
				return
			}
		}
	}()

	wg.Wait()
	close(done)
}

func (r *ServerRunner) handleTCPStream(ctx context.Context, sess *StealthSession, rawStream net.Conn, target string) {
	// CRITICAL FAIL-CLOSED ALLOWLIST CHECK (AUDIT.md #15).
	if !r.cfg.IsTargetAllowed(target) {
		r.rejectedTargets.Add(1)
		_ = rawStream.Close()
		return
	}

	dialer := net.Dialer{Timeout: r.opts.DialTimeout}
	targetConn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		_ = rawStream.Close()
		return
	}
	defer targetConn.Close()

	sess.trackStreamOpen()
	onClose := func() {
		sess.trackStreamClose()
	}
	var relayStream net.Conn
	if sess.irConn != nil {
		// v2 irproto.Stream supports native CloseWrite() half-close with 0 framing overhead.
		relayStream = newTrackedStream(rawStream, onClose)
	} else {
		relayStream = newHalfCloseStream(rawStream, onClose)
	}
	defer relayStream.Close()

	relayTCPHalfClose(ctx, relayStream, targetConn, r.opts.HalfCloseTimeout)
}

// relayTCPHalfClose relays bytes bidirectionally between a and b, propagating
// CloseWrite() half-close on both ends and applying a bounded wait deadline to
// the remaining direction once the first direction reaches EOF.
func relayTCPHalfClose(ctx context.Context, a, b net.Conn, halfCloseTimeout time.Duration) {
	doneCtx := make(chan struct{})
	defer close(doneCtx)
	go func() {
		select {
		case <-ctx.Done():
			now := time.Now()
			_ = a.SetDeadline(now)
			_ = b.SetDeadline(now)
		case <-doneCtx:
		}
	}()

	var firstDone atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		if firstDone.CompareAndSwap(false, true) && halfCloseTimeout > 0 {
			// Bound the remaining half-open read direction so broken peers cannot leak forever.
			_ = dst.SetReadDeadline(time.Now().Add(halfCloseTimeout))
		}
	}

	go copyDir(b, a)
	go copyDir(a, b)
	wg.Wait()
}

func (r *ServerRunner) handleUDPStream(ctx context.Context, sess *StealthSession, rawStream net.Conn, target string) {
	// CRITICAL FAIL-CLOSED ALLOWLIST CHECK (AUDIT.md #15).
	if !r.cfg.IsTargetAllowed(target) {
		r.rejectedTargets.Add(1)
		_ = rawStream.Close()
		return
	}

	dialer := net.Dialer{Timeout: r.opts.DialTimeout}
	udpConn, err := dialer.DialContext(ctx, "udp", target)
	if err != nil {
		_ = rawStream.Close()
		return
	}
	defer udpConn.Close()

	sess.trackStreamOpen()
	stream := newTrackedStream(rawStream, func() {
		sess.trackStreamClose()
	})
	defer stream.Close()

	relayUDPLengthPrefixed(ctx, stream, udpConn, r.opts.UDPIdleTimeout)
}

// relayUDPLengthPrefixed relays 2-byte big-endian length-prefixed datagrams
// ([uint16_be(len)][payload], 1..65535 bytes; len==0 ignored) between stream
// and udpConn with a shared idle timeout.
func relayUDPLengthPrefixed(ctx context.Context, stream net.Conn, udpConn net.Conn, idleTimeout time.Duration) {
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	done := make(chan struct{})
	closeBoth := func() {
		now := time.Now()
		_ = stream.SetDeadline(now)
		_ = udpConn.SetDeadline(now)
		_ = udpConn.Close()
		_ = stream.Close()
	}

	// Watchdog for context cancellation and UDP idle timeout.
	go func() {
		checkPeriod := idleTimeout / 2
		if checkPeriod <= 0 || checkPeriod > time.Second {
			checkPeriod = time.Second
		}
		if checkPeriod < 10*time.Millisecond {
			checkPeriod = 10 * time.Millisecond
		}
		ticker := time.NewTicker(checkPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				closeBoth()
				return
			case now := <-ticker.C:
				if idleTimeout > 0 {
					last := time.Unix(0, lastActivity.Load())
					if now.Sub(last) >= idleTimeout {
						closeBoth()
						return
					}
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Stream -> UDP target
	go func() {
		defer wg.Done()
		defer closeBoth()
		var hdr [2]byte
		buf := make([]byte, maxUDPDatagramSize)
		for {
			if _, err := io.ReadFull(stream, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			lastActivity.Store(time.Now().UnixNano())
			if n == 0 {
				// Length 0 is a valid no-op/keepalive frame.
				continue
			}
			if _, err := io.ReadFull(stream, buf[:n]); err != nil {
				return
			}
			lastActivity.Store(time.Now().UnixNano())
			if _, err := udpConn.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	// UDP target -> Stream
	go func() {
		defer wg.Done()
		defer closeBoth()
		frame := make([]byte, 2+maxUDPDatagramSize)
		for {
			n, err := udpConn.Read(frame[2:])
			if err != nil {
				return
			}
			if n <= 0 || n > maxUDPDatagramSize {
				continue
			}
			lastActivity.Store(time.Now().UnixNano())
			binary.BigEndian.PutUint16(frame[0:2], uint16(n))
			if err := writeFull(stream, frame[:2+n]); err != nil {
				return
			}
		}
	}()

	wg.Wait()
	close(done)
}
