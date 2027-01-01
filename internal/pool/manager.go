package pool

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/bpf"
	"paqet/internal/bridge"
	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/stealth/tls13"
	"paqet/internal/stealth/wire"
)

const (
	defaultDrainTimeout      = 30 * time.Second
	defaultDialTimeout       = 15 * time.Second
	defaultStreamOpenTimeout = 10 * time.Second
	defaultBackoffMin        = 500 * time.Millisecond
	defaultBackoffMax         = 30 * time.Second
	defaultPingTimeout          = 5 * time.Second
	defaultAutoProbeTimeout     = 10 * time.Second
	defaultTLS13RetryCooldown   = 15 * time.Minute
	defaultStaleSilentThreshold = 45 * time.Second
	defaultStaleProbeTimeout    = 1500 * time.Millisecond
)

var (
	ErrPoolClosed       = errors.New("pool: manager closed")
	ErrNoDialer         = errors.New("pool: SessionDialer is required")
	ErrNoPeerForFamily  = errors.New("pool: no peer address configured for active family")
	ErrInvalidIPv6CIDR  = errors.New("pool: invalid IPv6 CIDR prefix")
)

// DialRequest describes the exact local/remote endpoints for dialing a new stealth session.
type DialRequest struct {
	SessionID      string
	Family         string     // "ipv6" or "ipv4"
	StealthMode    string     // "tls13_real", "stateless_psk", or "auto"
	DesyncStrategy string     // "none", "auto", "split_disorder", "ttl_poison", or "custom_flags"
	LocalIP        netip.Addr // Optional explicit local IP (e.g. rotated IPv6 /64)
	LocalPort      uint16     // 0 => random ephemeral port
	RemoteAddr     netip.AddrPort
}

// SessionDialer dials and returns a ready StealthSession.
type SessionDialer interface {
	DialSession(ctx context.Context, req DialRequest) (*StealthSession, error)
}

// SubflowDialer is optionally implemented by a SessionDialer (such as PcapSessionDialer)
// to dial secondary StealthPacketConn subflows for Active-Active Multi-Path attachment.
type SubflowDialer interface {
	DialSubflow(ctx context.Context, req DialRequest) (net.PacketConn, error)
}

// SessionDialerFunc adapts a function to the SessionDialer interface.
type SessionDialerFunc func(ctx context.Context, req DialRequest) (*StealthSession, error)

func (f SessionDialerFunc) DialSession(ctx context.Context, req DialRequest) (*StealthSession, error) {
	return f(ctx, req)
}

// PoolStats is a point-in-time snapshot of PoolManager state for status reporting.
type PoolStats struct {
	Engine               string
	ActiveFamily         string
	ActiveStealthMode    string
	ActiveDesyncStrategy string
	ActiveMTU            int
	FailoverState        string
	IdleSleeping      bool
	TotalRotations    uint64
	ActiveStreams     int64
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

// PoolManagerOptions configures PoolManager behavior and injectable test seams.
type PoolManagerOptions struct {
	Dialer            SessionDialer
	Prober            Prober
	Clock             Clock
	DrainTimeout      time.Duration
	DialTimeout       time.Duration
	StreamOpenTimeout time.Duration
	BackoffMin           time.Duration
	BackoffMax           time.Duration
	PingTimeout          time.Duration
	StaleSilentThreshold time.Duration // Override post-idle silence threshold (default 45s)
	StaleProbeTimeout    time.Duration // Override post-idle liveness Ping timeout (default 1500ms)
	RandFloat64          func() float64 // Returns [0.0, 1.0)
	RandDuration         func(min, max time.Duration) time.Duration
}

type managedSession struct {
	sess          *StealthSession
	expiresAt     time.Time
	maxBytes      uint64
	rotating      bool
	drainDeadline time.Time
}

// PoolManager coordinates multi-session KCP+smux pooling, proactive make-before-break
// rotation, reactive backoff replacement, dual-stack IPv6/IPv4 failover, and
// Zero-Idle-Chatter lifecycle management.
type PoolManager struct {
	cfg *irconfig.Config

	dialer            SessionDialer
	clock             Clock
	drainTimeout      time.Duration
	dialTimeout       time.Duration
	streamOpenTimeout time.Duration
	backoffMin           time.Duration
	backoffMax           time.Duration
	pingTimeout          time.Duration
	staleSilentThreshold time.Duration
	staleProbeTimeout    time.Duration
	randFloat            func() float64
	randDur              func(min, max time.Duration) time.Duration

	ipv6RotPrefix netip.Prefix
	hasIPv6Rot    bool
	peerIPv4      netip.AddrPort
	peerIPv6      netip.AddrPort

	idle     *IdleController
	failover *FailoverController

	mu              sync.Mutex
	sessions        []*managedSession
	draining        []*managedSession
	inFlightDials   int
	wakeDialCh      chan struct{}
	backoffFailures int
	nextDialAt      time.Time
	started         bool

	sessSeq                atomic.Uint64
	rrCounter              atomic.Uint64
	totalRotations         atomic.Uint64
	activeStreams          atomic.Int64
	closedTxWireBytes      atomic.Uint64
	closedTxPayloadBytes   atomic.Uint64
	closedPacedPackets     atomic.Uint64
	closedUDPBypassPackets atomic.Uint64
	stickyStateless      atomic.Bool
	cachedDesyncActive   atomic.Bool
	lastTLS13RetryNs     atomic.Int64
	activeStealthMode    atomic.Value // string: "tls13_real" or "stateless_psk"
	activeDesyncStrategy atomic.Value // string: "none", "split_disorder", "ttl_poison", or "custom_flags"
	closed               atomic.Bool
	closeOnce         sync.Once

	maintWakeCh chan struct{}
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

// NewPoolManager constructs a PoolManager for cfg and opts.
func NewPoolManager(cfg *irconfig.Config, opts PoolManagerOptions) (*PoolManager, error) {
	if cfg == nil {
		return nil, errors.New("pool: nil config")
	}
	if opts.Dialer == nil {
		return nil, ErrNoDialer
	}

	clk := opts.Clock
	if clk == nil {
		clk = RealClock{}
	}
	drainTO := opts.DrainTimeout
	if drainTO <= 0 {
		drainTO = defaultDrainTimeout
	}
	dialTO := opts.DialTimeout
	if dialTO <= 0 {
		dialTO = defaultDialTimeout
	}
	openTO := opts.StreamOpenTimeout
	if openTO <= 0 {
		openTO = defaultStreamOpenTimeout
	}
	backoffMin := opts.BackoffMin
	if backoffMin <= 0 {
		backoffMin = defaultBackoffMin
	}
	backoffMax := opts.BackoffMax
	if backoffMax < backoffMin {
		backoffMax = defaultBackoffMax
		if backoffMax < backoffMin {
			backoffMax = backoffMin
		}
	}
	pingTO := opts.PingTimeout
	if pingTO <= 0 {
		pingTO = defaultPingTimeout
	}
	staleSilentThresh := opts.StaleSilentThreshold
	if staleSilentThresh <= 0 {
		staleSilentThresh = defaultStaleSilentThreshold
	}
	staleProbeTO := opts.StaleProbeTimeout
	if staleProbeTO <= 0 {
		staleProbeTO = defaultStaleProbeTimeout
	}
	randDur := opts.RandDuration
	if randDur == nil {
		randDur = cryptoRandDuration
	}
	randFloat := opts.RandFloat64
	if randFloat == nil {
		randFloat = cryptoRandFloat64
	}

	m := &PoolManager{
		cfg:                  cfg,
		dialer:               opts.Dialer,
		clock:                clk,
		drainTimeout:         drainTO,
		dialTimeout:          dialTO,
		streamOpenTimeout:    openTO,
		backoffMin:           backoffMin,
		backoffMax:           backoffMax,
		pingTimeout:          pingTO,
		staleSilentThreshold: staleSilentThresh,
		staleProbeTimeout:    staleProbeTO,
		randFloat:            randFloat,
		randDur:              randDur,
		maintWakeCh:          make(chan struct{}, 1),
	}
	if cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK {
		m.activeStealthMode.Store(irconfig.StealthModeStatelessPSK)
	} else {
		m.activeStealthMode.Store(irconfig.StealthModeTLS13Real)
	}
	initDesync := cfg.Stealth.Desync.EffectiveStrategy()
	if initDesync == irconfig.DesyncStrategyAuto || initDesync == "" {
		initDesync = irconfig.DesyncStrategyNone
	}
	m.activeDesyncStrategy.Store(initDesync)

	if s := strings.TrimSpace(cfg.Network.PeerIPv4); s != "" {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
			m.peerIPv4 = netip.AddrPortFrom(ip, cfg.Network.TunnelPort)
		}
	}
	if s := strings.TrimSpace(cfg.Network.PeerIPv6); s != "" {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is6() && !ip.Is4In6() {
			m.peerIPv6 = netip.AddrPortFrom(ip, cfg.Network.TunnelPort)
		}
	}
	if s := strings.TrimSpace(cfg.Network.IPv6RotationCIDR); s != "" {
		pfx, err := netip.ParsePrefix(s)
		if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: %q", ErrInvalidIPv6CIDR, s)
		}
		m.ipv6RotPrefix = pfx.Masked()
		m.hasIPv6Rot = true
	}

	m.idle = NewIdleController(IdleOptions{
		ZeroChatter:  cfg.Stealth.Idle.ZeroChatterEnabled(),
		IdleCloseMin: cfg.Stealth.Idle.IdleCloseMin.Duration,
		IdleCloseMax: cfg.Stealth.Idle.IdleCloseMax.Duration,
		KeepaliveMin: cfg.Stealth.Idle.KeepaliveMin.Duration,
		KeepaliveMax: cfg.Stealth.Idle.KeepaliveMax.Duration,
		Clock:        clk,
		RandDuration: randDur,
		OnIdleClose:  m.handleIdleClose,
		OnKeepalive:  m.handleKeepalive,
	})

	prober := opts.Prober
	if prober == nil {
		prober = ProberFunc(m.defaultProbe)
	}
	probeTO := pingTO
	if (cfg.Stealth.Mode == irconfig.StealthModeAuto || cfg.Stealth.Desync.EffectiveStrategy() == irconfig.DesyncStrategyAuto) &&
		probeTO < defaultAutoProbeTimeout {
		probeTO = defaultAutoProbeTimeout
	}
	m.failover = NewFailoverController(FailoverOptions{
		Mode:            cfg.Network.Mode,
		PreferIPv6:      cfg.Network.PreferIPv6Enabled(),
		ProbeInterval:   cfg.Network.Failover.ProbeInterval.Duration,
		DownThreshold:   cfg.Network.Failover.DownThreshold,
		RecoverCooldown: cfg.Network.Failover.RecoverCooldown.Duration,
		ProbeTimeout:    probeTO,
		Clock:           clk,
		Prober:          prober,
		IsIdle:          m.idle.IsSleeping,
		OnSwitch:        m.handleFailoverSwitch,
	})

	return m, nil
}

// Failover returns the underlying FailoverController (for diagnostics or tests).
func (m *PoolManager) Failover() *FailoverController { return m.failover }

// Idle returns the underlying IdleController (for diagnostics or tests).
func (m *PoolManager) Idle() *IdleController { return m.idle }

// Start begins background failover, idle, and proactive rotation loops.
// When zero_chatter is enabled, zero sessions are dialed until the first OpenStream call.
func (m *PoolManager) Start(ctx context.Context) error {
	if m.closed.Load() {
		return ErrPoolClosed
	}
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = true
	m.ctx, m.cancel = context.WithCancel(ctx)
	runCtx := m.ctx
	m.mu.Unlock()

	m.idle.Start(runCtx)
	m.failover.Start(runCtx)

	m.wg.Add(1)
	go m.maintenanceLoop(runCtx)

	if !m.idle.ZeroChatter() {
		m.signalMaint()
	}
	return nil
}

// Close stops all controllers, cancels background dials, and gracefully closes
// every active and draining session (transmitting FIN+ACK).
func (m *PoolManager) Close() error {
	var firstErr error
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		m.idle.Stop()
		m.failover.Stop()

		m.mu.Lock()
		cancel := m.cancel
		if m.wakeDialCh != nil {
			close(m.wakeDialCh)
			m.wakeDialCh = nil
		}
		all := make([]*StealthSession, 0, len(m.sessions)+len(m.draining))
		for _, ms := range m.sessions {
			all = append(all, ms.sess)
		}
		for _, ms := range m.draining {
			all = append(all, ms.sess)
		}
		m.sessions = nil
		m.draining = nil
		m.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		for _, s := range all {
			m.recordClosedSessionStats(s)
			if err := s.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		m.wg.Wait()
	})
	return firstErr
}

// verifyStaleSessionLiveness probes an existing session under zero_chatter mode when it
// has been completely silent for >= staleSilentThreshold (default 45s) so an intermediate
// NAT/DPI-expired flow is evicted immediately instead of stalling the first user stream.
func (m *PoolManager) verifyStaleSessionLiveness(ctx context.Context, sess *StealthSession) error {
	if !m.idle.ZeroChatter() || sess == nil {
		return nil
	}
	thresh := m.staleSilentThreshold
	if thresh <= 0 {
		thresh = defaultStaleSilentThreshold
	}
	lastRx := sess.LastRxAt()
	if lastRx.IsZero() || m.clock.Now().Sub(lastRx) < thresh {
		return nil
	}
	probeTO := m.staleProbeTimeout
	if probeTO <= 0 {
		probeTO = defaultStaleProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTO)
	defer cancel()
	return sess.Ping(probeCtx)
}

// OpenStream lazily wakes the pool if idle-sleeping, selects the least-loaded
// healthy session (dialing if needed), and opens a framed stream for proto ("tcp"
// or "udp") targeting target ("host:port").
func (m *PoolManager) OpenStream(ctx context.Context, proto, target string) (net.Conn, error) {
	if m.closed.Load() {
		return nil, ErrPoolClosed
	}
	if proto != irconfig.ProtoTCP && proto != irconfig.ProtoUDP {
		return nil, fmt.Errorf("%w: %q", ErrInvalidProto, proto)
	}

	m.idle.Wake()

	maxAttempts := m.sessionCount() + 2
	if maxAttempts < 2 {
		maxAttempts = 2
	}
	openAttempts := 0
	for attempt := 0; attempt < maxAttempts; attempt++ {
		sess := m.pickSession()
		if sess == nil {
			var err error
			sess, err = m.ensureOneSession(ctx)
			if err != nil {
				if m.activeStreams.Load() == 0 && m.sessionCount() == 0 {
					m.idle.SleepIfEmpty()
				}
				return nil, err
			}
		} else if err := m.verifyStaleSessionLiveness(ctx, sess); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			m.handleBrokenSession(sess)
			continue
		}

		// Trigger background fill up to pool.sessions when awake.
		if m.sessionCount() < m.targetSessions() {
			m.signalMaint()
		}

		openCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && m.streamOpenTimeout > 0 {
			openCtx, cancel = context.WithTimeout(ctx, m.streamOpenTimeout)
		}
		conn, err := sess.OpenStream(openCtx, proto, target)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}

		// If caller context cancelled, don't blame the session.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		// Session is dead/broken or draining race: remove/rotate reactively and retry once.
		if !errors.Is(err, ErrSessionDrain) {
			m.handleBrokenSession(sess)
		}
		openAttempts++
		if openAttempts >= 2 {
			break
		}
	}

	if m.activeStreams.Load() == 0 && m.sessionCount() == 0 {
		m.idle.SleepIfEmpty()
	}
	return nil, errors.New("pool: failed to open stream after retry")
}

// OpenDatagramFlow lazily wakes the pool if idle-sleeping, selects a healthy
// session, and registers an unreliable UDP datagram bypass flow for target.
// Returns bridge.ErrDatagramUnsupported when udp_mode is "stream" or unsupported.
func (m *PoolManager) OpenDatagramFlow(ctx context.Context, target string) (bridge.DatagramConn, error) {
	if m.closed.Load() {
		return nil, ErrPoolClosed
	}
	if m.cfg.Transport.EffectiveUDPMode() == irconfig.UDPModeStream {
		return nil, bridge.ErrDatagramUnsupported
	}

	m.idle.Wake()

	maxAttempts := m.sessionCount() + 2
	if maxAttempts < 2 {
		maxAttempts = 2
	}
	openAttempts := 0
	for attempt := 0; attempt < maxAttempts; attempt++ {
		sess := m.pickSession()
		if sess == nil {
			var err error
			sess, err = m.ensureOneSession(ctx)
			if err != nil {
				if m.activeStreams.Load() == 0 && m.sessionCount() == 0 {
					m.idle.SleepIfEmpty()
				}
				return nil, err
			}
		} else if err := m.verifyStaleSessionLiveness(ctx, sess); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			m.handleBrokenSession(sess)
			continue
		}

		if m.sessionCount() < m.targetSessions() {
			m.signalMaint()
		}

		openCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && m.streamOpenTimeout > 0 {
			openCtx, cancel = context.WithTimeout(ctx, m.streamOpenTimeout)
		}
		dconn, err := sess.OpenDatagramFlow(openCtx, target)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return dconn, nil
		}
		if errors.Is(err, bridge.ErrDatagramUnsupported) {
			return nil, bridge.ErrDatagramUnsupported
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(err, ErrSessionDrain) {
			m.handleBrokenSession(sess)
		}
		openAttempts++
		if openAttempts >= 2 {
			break
		}
	}

	if m.activeStreams.Load() == 0 && m.sessionCount() == 0 {
		m.idle.SleepIfEmpty()
	}
	return nil, errors.New("pool: failed to open datagram flow after retry")
}

func (m *PoolManager) recordClosedSessionStats(s *StealthSession) {
	if s == nil {
		return
	}
	ws := s.WireStats()
	m.closedTxWireBytes.Add(ws.TxWireBytes)
	m.closedTxPayloadBytes.Add(s.BytesTx())
	m.closedPacedPackets.Add(ws.PacedPackets)
	m.closedUDPBypassPackets.Add(ws.UDPBypassPackets)
}

// Stats returns a point-in-time PoolStats snapshot for status reporting.
func (m *PoolManager) Stats() PoolStats {
	txWire := m.closedTxWireBytes.Load()
	txPayload := m.closedTxPayloadBytes.Load()
	paced := m.closedPacedPackets.Load()
	udpBypass := m.closedUDPBypassPackets.Load()

	var (
		btlBwSum      float64
		srttSum       float64
		srttCount     int
		lossSum       float64
		fecSum        float64
		retransSum    float64
		telemetryCnt  int
		activePaths   int
		activeMTU     int
		allPathStats  []PathStats
	)

	m.mu.Lock()
	sessStats := make([]SessionStats, 0, len(m.sessions)+len(m.draining))
	for _, ms := range m.sessions {
		st := ms.sess.Stats()
		sessStats = append(sessStats, st)
		ws := ms.sess.WireStats()
		txWire += ws.TxWireBytes
		txPayload += st.BytesTx
		paced += ws.PacedPackets
		udpBypass += ws.UDPBypassPackets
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
	}
	for _, ms := range m.draining {
		st := ms.sess.Stats()
		sessStats = append(sessStats, st)
		ws := ms.sess.WireStats()
		txWire += ws.TxWireBytes
		txPayload += st.BytesTx
		paced += ws.PacedPackets
		udpBypass += ws.UDPBypassPackets
	}
	m.mu.Unlock()

	var ratio float64
	if txPayload > 0 {
		ratio = float64(txWire) / float64(txPayload)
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

	activeFamily := m.failover.ActiveFamily()
	if activeMTU == 0 {
		activeMTU = configuredBaseMTU(m.cfg, activeFamily)
	}

	return PoolStats{
		Engine:               m.cfg.Transport.EffectiveEngine(),
		ActiveFamily:         activeFamily,
		ActiveStealthMode:    m.ActiveStealthMode(),
		ActiveDesyncStrategy: m.ActiveDesyncStrategy(),
		ActiveMTU:            activeMTU,
		FailoverState:        m.failover.State(),
		IdleSleeping:      m.idle.IsSleeping(),
		TotalRotations:    m.totalRotations.Load(),
		ActiveStreams:     m.activeStreams.Load(),
		TxWireBytes:       txWire,
		TxPayloadBytes:    txPayload,
		WireOverheadRatio: ratio,
		PacedPackets:      paced,
		UDPBypassPackets:  udpBypass,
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

// ActiveStealthMode returns the currently active stealth wire mode ("tls13_real" or "stateless_psk").
func (m *PoolManager) ActiveStealthMode() string {
	if v, ok := m.activeStealthMode.Load().(string); ok && v != "" {
		return v
	}
	if m.cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK {
		return irconfig.StealthModeStatelessPSK
	}
	return irconfig.StealthModeTLS13Real
}

// ActiveDesyncStrategy returns the active raw-packet desync strategy
// ("none", "split_disorder", "ttl_poison", or "custom_flags").
func (m *PoolManager) ActiveDesyncStrategy() string {
	if v, ok := m.activeDesyncStrategy.Load().(string); ok && v != "" {
		return v
	}
	s := m.cfg.Stealth.Desync.EffectiveStrategy()
	if s == "" || s == irconfig.DesyncStrategyAuto {
		return irconfig.DesyncStrategyNone
	}
	return s
}

func (m *PoolManager) recordActiveStealthMode(mode string) {
	if mode == irconfig.StealthModeStatelessPSK {
		if !m.stickyStateless.Swap(true) {
			m.lastTLS13RetryNs.Store(m.clock.Now().UnixNano())
		}
		m.activeStealthMode.Store(irconfig.StealthModeStatelessPSK)
		return
	}
	m.stickyStateless.Store(false)
	if !m.cachedDesyncActive.Load() {
		m.lastTLS13RetryNs.Store(0)
	}
	m.activeStealthMode.Store(irconfig.StealthModeTLS13Real)
}

func (m *PoolManager) recordActiveStealthAndDesync(mode, desyncStrategy string) {
	if desyncStrategy == "" {
		desyncStrategy = irconfig.DesyncStrategyNone
	}
	m.activeDesyncStrategy.Store(desyncStrategy)
	if m.cfg.Stealth.Desync.EffectiveStrategy() == irconfig.DesyncStrategyAuto {
		if mode != irconfig.StealthModeTLS13Real || desyncStrategy != irconfig.DesyncStrategyNone {
			if !m.cachedDesyncActive.Swap(true) {
				m.lastTLS13RetryNs.Store(m.clock.Now().UnixNano())
			}
		} else {
			m.cachedDesyncActive.Store(false)
			m.lastTLS13RetryNs.Store(0)
		}
	}
	m.recordActiveStealthMode(mode)
}

func (m *PoolManager) invalidateCachedAutoPuncher() {
	m.cachedDesyncActive.Store(false)
	m.stickyStateless.Store(false)
	m.lastTLS13RetryNs.Store(0)
}

func (m *PoolManager) allowTLS13RecoveryRetry() bool {
	canRetryStealth := m.cfg.Stealth.Mode == irconfig.StealthModeAuto && m.stickyStateless.Load()
	canRetryDesync := m.cfg.Stealth.Desync.EffectiveStrategy() == irconfig.DesyncStrategyAuto && m.cachedDesyncActive.Load()
	if !canRetryStealth && !canRetryDesync {
		return false
	}
	nowNs := m.clock.Now().UnixNano()
	cooldownNs := int64(defaultTLS13RetryCooldown)
	for {
		prev := m.lastTLS13RetryNs.Load()
		if prev != 0 && nowNs >= prev && nowNs-prev < cooldownNs {
			return false
		}
		if m.lastTLS13RetryNs.CompareAndSwap(prev, nowNs) {
			return true
		}
	}
}

func (m *PoolManager) targetSessions() int {
	n := m.cfg.Pool.Sessions
	if n < 1 {
		return 1
	}
	return n
}

func (m *PoolManager) sessionCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// pickSession chooses the least-loaded healthy non-draining session (with round-robin tie-breaking),
// preferring sessions on the current failover active family.
func (m *PoolManager) pickSession() *StealthSession {
	activeFam := m.failover.ActiveFamily()

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.sessions) == 0 {
		return nil
	}

	start := int(m.rrCounter.Add(1) % uint64(len(m.sessions)))
	var bestPreferred *StealthSession
	var bestPreferredLoad int64 = -1
	var bestAny *StealthSession
	var bestAnyLoad int64 = -1

	for i := 0; i < len(m.sessions); i++ {
		ms := m.sessions[(start+i)%len(m.sessions)]
		s := ms.sess
		if s.IsClosed() || s.IsDraining() {
			continue
		}
		load := s.ActiveStreams()
		if s.Family() == activeFam {
			if bestPreferred == nil || load < bestPreferredLoad {
				bestPreferred = s
				bestPreferredLoad = load
			}
		}
		if bestAny == nil || load < bestAnyLoad {
			bestAny = s
			bestAnyLoad = load
		}
	}

	if bestPreferred != nil {
		return bestPreferred
	}
	return bestAny
}

func (m *PoolManager) ensureOneSession(ctx context.Context) (*StealthSession, error) {
	for {
		if m.closed.Load() {
			return nil, ErrPoolClosed
		}
		if s := m.pickSession(); s != nil {
			return s, nil
		}

		m.mu.Lock()
		if m.wakeDialCh != nil {
			waitCh := m.wakeDialCh
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		wakeCh := make(chan struct{})
		m.wakeDialCh = wakeCh
		m.inFlightDials++
		m.mu.Unlock()

		fam := m.failover.ActiveFamily()
		altFam := m.failover.AlternateFamily(fam)

		// When dual-stack fallback is available and the caller set a deadline,
		// reserve half the remaining budget so a timed-out active family cannot
		// starve the alternate family fallback within the same wake attempt.
		firstCtx := ctx
		var firstCancel context.CancelFunc
		if altFam != "" {
			if dl, ok := ctx.Deadline(); ok {
				if rem := time.Until(dl); rem >= 2*time.Second {
					firstCtx, firstCancel = context.WithTimeout(ctx, rem/2)
				}
			}
		}
		ms, err := m.dialManagedSession(firstCtx, fam)
		if firstCancel != nil {
			firstCancel()
		}

		dialedFam := fam
		usedFallback := false
		if err != nil && altFam != "" && ctx.Err() == nil && !m.closed.Load() {
			m.failover.ReportFailure(fam)
			altMS, altErr := m.dialManagedSession(ctx, altFam)
			if altErr == nil {
				ms = altMS
				err = nil
				dialedFam = altFam
				usedFallback = true
			} else {
				err = altErr
				dialedFam = altFam
			}
		}

		m.mu.Lock()
		m.inFlightDials--
		if m.wakeDialCh == wakeCh {
			close(wakeCh)
			m.wakeDialCh = nil
		}
		if err != nil {
			m.recordDialFailureLocked()
			m.mu.Unlock()
			m.failover.ReportFailure(dialedFam)
			return nil, err
		}
		if m.closed.Load() {
			m.mu.Unlock()
			_ = ms.sess.Close()
			return nil, ErrPoolClosed
		}
		m.backoffFailures = 0
		m.nextDialAt = time.Time{}
		m.sessions = append(m.sessions, ms)
		m.mu.Unlock()

		if usedFallback {
			m.failover.SwitchImmediate(dialedFam)
		}
		m.failover.ReportSuccess(dialedFam)
		m.signalMaint()
		return ms.sess, nil
	}
}

func (m *PoolManager) dialManagedSession(ctx context.Context, family string) (*managedSession, error) {
	return m.dialManagedSessionWithProbe(ctx, family, false)
}

func (m *PoolManager) dialManagedSessionWithProbe(ctx context.Context, family string, retryTLS13 bool) (*managedSession, error) {
	req, err := m.buildDialRequestWithProbe(family, retryTLS13)
	if err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithCancel(ctx)
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && m.dialTimeout > 0 {
		cancel()
		dialCtx, cancel = context.WithTimeout(ctx, m.dialTimeout)
	}
	defer cancel()

	m.mu.Lock()
	mgrCtx := m.ctx
	m.mu.Unlock()
	if mgrCtx != nil {
		stop := context.AfterFunc(mgrCtx, cancel)
		defer stop()
	}

	usedCachedDesync := m.cfg.Stealth.Desync.EffectiveStrategy() == irconfig.DesyncStrategyAuto &&
		!retryTLS13 && req.DesyncStrategy != irconfig.DesyncStrategyAuto

	sess, err := m.dialer.DialSession(dialCtx, req)
	if err != nil && usedCachedDesync && ctx.Err() == nil && dialCtx.Err() == nil {
		// Cached Auto-Puncher winner stopped working (e.g. censor escalated):
		// invalidate cache and immediately re-run full Auto-Puncher cascade.
		m.invalidateCachedAutoPuncher()
		cascadeReq := req
		cascadeReq.StealthMode = m.cfg.Stealth.Mode
		if cascadeReq.StealthMode == "" {
			cascadeReq.StealthMode = irconfig.StealthModeTLS13Real
		}
		cascadeReq.DesyncStrategy = irconfig.DesyncStrategyAuto
		sess, err = m.dialer.DialSession(dialCtx, cascadeReq)
	}
	if err != nil {
		return nil, err
	}

	m.recordActiveStealthAndDesync(sess.StealthMode(), sess.DesyncStrategy())
	sess.SetCallbacks(m.onSessionStreamDelta, m.onSessionDrained)

	// Attach configured Active-Active Multi-Path secondary subflows asynchronously
	// (dual-stack bond & IPv6 /64 stripes) so the primary StealthSession returns
	// immediately and the first user stream never blocks on secondary dials.
	if m.cfg.Network.Multipath.Enabled &&
		m.cfg.Network.Multipath.EffectiveMode() != irconfig.MultipathModeOff &&
		m.cfg.Transport.EffectiveEngine() == irconfig.EngineV2 {
		if sd, ok := m.dialer.(SubflowDialer); ok {
			subPrimaryReq := req
			// Preserve "auto" for secondary subflows: each address family (IPv4 vs IPv6)
			// faces independent DPI/SYN-drop conditions, so a clean IPv6 tls13_real primary
			// must never bypass auto -> stateless_psk fallback on a SYN-dropped IPv4 subflow.
			if m.cfg.Stealth.Mode == irconfig.StealthModeAuto {
				subPrimaryReq.StealthMode = irconfig.StealthModeAuto
			} else if sess.StealthMode() != "" {
				subPrimaryReq.StealthMode = sess.StealthMode()
			}
			if m.cfg.Stealth.Desync.EffectiveStrategy() == irconfig.DesyncStrategyAuto {
				subPrimaryReq.DesyncStrategy = irconfig.DesyncStrategyAuto
			} else if sess.DesyncStrategy() != "" {
				subPrimaryReq.DesyncStrategy = sess.DesyncStrategy()
			}
			m.mu.Lock()
			if !m.closed.Load() && !sess.IsClosed() {
				baseCtx := m.ctx
				if baseCtx == nil {
					baseCtx = context.Background()
				}
				m.wg.Add(1)
				m.mu.Unlock()
				go func() {
					defer m.wg.Done()
					m.attachConfiguredSubflows(baseCtx, sess, sd, subPrimaryReq)
				}()
			} else {
				m.mu.Unlock()
			}
		}
	}

	now := m.clock.Now()
	lifetime := m.randDur(m.cfg.Pool.RotateMinDuration.Duration, m.cfg.Pool.RotateMaxDuration.Duration)
	if lifetime <= 0 {
		lifetime = irconfig.DefaultRotateMinDur
	}

	var maxBytes uint64
	if m.cfg.Pool.RotateMaxBytes > 0 {
		// Apply ±20% jitter: factor in [0.8, 1.2)
		factor := 0.8 + 0.4*m.randFloat()
		maxBytes = uint64(float64(m.cfg.Pool.RotateMaxBytes) * factor)
		if maxBytes == 0 {
			maxBytes = 1
		}
	}

	return &managedSession{
		sess:      sess,
		expiresAt: now.Add(lifetime),
		maxBytes:  maxBytes,
	}, nil
}

func (m *PoolManager) attachConfiguredSubflows(ctx context.Context, sess *StealthSession, sd SubflowDialer, primaryReq DialRequest) {
	usedIPv6 := make(map[netip.Addr]struct{})
	if primaryReq.LocalIP.IsValid() && primaryReq.LocalIP.Is6() {
		usedIPv6[primaryReq.LocalIP] = struct{}{}
	}
	nextDistinctIPv6 := func() netip.Addr {
		if !m.hasIPv6Rot {
			return netip.Addr{}
		}
		for i := 0; i < 16; i++ {
			ip, err := RandomIPv6InCIDR(m.ipv6RotPrefix)
			if err != nil {
				return netip.Addr{}
			}
			if _, exists := usedIPv6[ip]; !exists {
				usedIPv6[ip] = struct{}{}
				return ip
			}
		}
		return netip.Addr{}
	}

	var specs []DialRequest
	ipv6Count := 0
	if primaryReq.Family == FamilyIPv6 {
		ipv6Count = 1
	}

	// 1. Dual-stack bonding: attach the complementary address family simultaneously.
	if m.cfg.Network.Multipath.BondDualStack {
		if primaryReq.Family == FamilyIPv6 && m.peerIPv4.IsValid() {
			specs = append(specs, DialRequest{
				SessionID:      primaryReq.SessionID + "-p-v4",
				Family:         FamilyIPv4,
				StealthMode:    primaryReq.StealthMode,
				DesyncStrategy: primaryReq.DesyncStrategy,
				RemoteAddr:     m.peerIPv4,
			})
		} else if primaryReq.Family == FamilyIPv4 && m.peerIPv6.IsValid() {
			specs = append(specs, DialRequest{
				SessionID:      primaryReq.SessionID + "-p-v6",
				Family:         FamilyIPv6,
				StealthMode:    primaryReq.StealthMode,
				DesyncStrategy: primaryReq.DesyncStrategy,
				LocalIP:        nextDistinctIPv6(),
				RemoteAddr:     m.peerIPv6,
			})
			ipv6Count++
		}
	}

	// 2. Multi-IPv6 /64 striping: allocate distinct rotated source IPs up to ipv6_stripes.
	wantV6Stripes := m.cfg.Network.Multipath.EffectiveIPv6Stripes()
	if wantV6Stripes > 1 && m.peerIPv6.IsValid() {
		for ipv6Count < wantV6Stripes {
			specs = append(specs, DialRequest{
				SessionID:      fmt.Sprintf("%s-v6-%d", primaryReq.SessionID, ipv6Count),
				Family:         FamilyIPv6,
				StealthMode:    primaryReq.StealthMode,
				DesyncStrategy: primaryReq.DesyncStrategy,
				LocalIP:        nextDistinctIPv6(),
				RemoteAddr:     m.peerIPv6,
			})
			ipv6Count++
		}
	}

	subTimeout := m.dialTimeout
	if subTimeout <= 0 || subTimeout > 10*time.Second {
		subTimeout = 10 * time.Second
	}
	for _, subReq := range specs {
		if ctx.Err() != nil || sess.IsClosed() || m.closed.Load() {
			return
		}
		subCtx, cancel := context.WithTimeout(ctx, subTimeout)
		subPC, err := sd.DialSubflow(subCtx, subReq)
		if err != nil {
			slog.Warn("secondary subflow dial failed",
				"session", subReq.SessionID,
				"family", subReq.Family,
				"stealth_mode", subReq.StealthMode,
				"err", err,
			)
			cancel()
			continue
		}
		if _, err := sess.AttachSubflow(subCtx, subPC, subReq.RemoteAddr, subReq.Family); err != nil {
			slog.Warn("secondary subflow attach failed",
				"session", subReq.SessionID,
				"family", subReq.Family,
				"stealth_mode", subReq.StealthMode,
				"err", err,
			)
			_ = subPC.Close()
		}
		cancel()
	}
}

func (m *PoolManager) buildDialRequest(family string) (DialRequest, error) {
	return m.buildDialRequestWithProbe(family, false)
}

func (m *PoolManager) buildDialRequestWithProbe(family string, retryTLS13 bool) (DialRequest, error) {
	var remote netip.AddrPort
	var localIP netip.Addr

	switch family {
	case FamilyIPv6:
		if !m.peerIPv6.IsValid() {
			return DialRequest{}, fmt.Errorf("%w: ipv6", ErrNoPeerForFamily)
		}
		remote = m.peerIPv6
		if m.hasIPv6Rot {
			ip, err := RandomIPv6InCIDR(m.ipv6RotPrefix)
			if err != nil {
				return DialRequest{}, err
			}
			localIP = ip
		}
	case FamilyIPv4:
		if !m.peerIPv4.IsValid() {
			return DialRequest{}, fmt.Errorf("%w: ipv4", ErrNoPeerForFamily)
		}
		remote = m.peerIPv4
	default:
		return DialRequest{}, fmt.Errorf("%w: %q", ErrNoPeerForFamily, family)
	}

	stealthMode := m.cfg.Stealth.Mode
	if stealthMode == "" {
		stealthMode = irconfig.StealthModeTLS13Real
	}
	desyncStrategy := m.cfg.Stealth.Desync.EffectiveStrategy()
	if desyncStrategy == irconfig.DesyncStrategyAuto {
		if !retryTLS13 && m.cachedDesyncActive.Load() {
			// Reuse cached Auto-Puncher winner directly until proactive rotation cooldown re-probes.
			stealthMode = m.ActiveStealthMode()
			desyncStrategy = m.ActiveDesyncStrategy()
		}
	} else if stealthMode == irconfig.StealthModeAuto && !retryTLS13 && m.stickyStateless.Load() {
		// Once switched to stateless_psk during active SYN/ClientHello censorship,
		// emit 0 SYN packets for normal pool-fill/replacement dials until proactive rotation retries tls13_real.
		stealthMode = irconfig.StealthModeStatelessPSK
	}

	id := fmt.Sprintf("sess-%d", m.sessSeq.Add(1))
	return DialRequest{
		SessionID:      id,
		Family:         family,
		StealthMode:    stealthMode,
		DesyncStrategy: desyncStrategy,
		LocalIP:        localIP,
		LocalPort:      0, // Always request fresh ephemeral port
		RemoteAddr:     remote,
	}, nil
}

func (m *PoolManager) onSessionStreamDelta(delta int64) {
	if delta > 0 {
		m.activeStreams.Add(delta)
		m.idle.StreamOpened()
	} else if delta < 0 {
		m.activeStreams.Add(delta)
		m.idle.StreamClosed()
	}
}

func (m *PoolManager) onSessionDrained(sess *StealthSession) {
	if sess == nil {
		return
	}
	var shouldClose bool
	m.mu.Lock()
	for i, ms := range m.draining {
		if ms.sess == sess {
			m.draining = append(m.draining[:i], m.draining[i+1:]...)
			shouldClose = true
			break
		}
	}
	m.mu.Unlock()

	if shouldClose {
		m.recordClosedSessionStats(sess)
		// Close asynchronously so closing from a stream Close() never deadlocks smux.
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			_ = sess.Close()
		}()
	}
}

func (m *PoolManager) handleBrokenSession(sess *StealthSession) {
	if sess == nil {
		return
	}
	removed := false
	m.mu.Lock()
	for i, ms := range m.sessions {
		if ms.sess == sess {
			m.sessions = append(m.sessions[:i], m.sessions[i+1:]...)
			removed = true
			break
		}
	}
	for i, ms := range m.draining {
		if ms.sess == sess {
			m.draining = append(m.draining[:i], m.draining[i+1:]...)
			removed = true
			break
		}
	}
	m.mu.Unlock()

	if removed {
		m.recordClosedSessionStats(sess)
		_ = sess.Close()
		m.failover.ReportFailure(sess.Family())
		m.signalMaint()
	}
}

func (m *PoolManager) handleIdleClose() {
	m.mu.Lock()
	if m.activeStreams.Load() > 0 || !m.idle.IsSleeping() {
		m.mu.Unlock()
		return
	}
	toClose := make([]*StealthSession, 0, len(m.sessions)+len(m.draining))
	closingSet := make(map[*StealthSession]struct{}, len(m.sessions)+len(m.draining))
	for _, ms := range m.sessions {
		ms.sess.draining.Store(true)
		toClose = append(toClose, ms.sess)
		closingSet[ms.sess] = struct{}{}
	}
	for _, ms := range m.draining {
		ms.sess.draining.Store(true)
		toClose = append(toClose, ms.sess)
		closingSet[ms.sess] = struct{}{}
	}
	m.backoffFailures = 0
	m.nextDialAt = time.Time{}
	m.mu.Unlock()

	// Reset dual-stack failover back to preferred on deep idle sleep (0 packets
	// emitted) so the next wake never remains wedged on a dead backup family.
	m.failover.ResetToPreferred()

	for _, s := range toClose {
		m.recordClosedSessionStats(s)
		_ = s.Close()
	}

	m.mu.Lock()
	keptSess := m.sessions[:0]
	for _, ms := range m.sessions {
		if _, closed := closingSet[ms.sess]; !closed {
			keptSess = append(keptSess, ms)
		}
	}
	m.sessions = keptSess
	keptDrain := m.draining[:0]
	for _, ms := range m.draining {
		if _, closed := closingSet[ms.sess]; !closed {
			keptDrain = append(keptDrain, ms)
		}
	}
	m.draining = keptDrain
	m.mu.Unlock()
}

func (m *PoolManager) handleKeepalive() {
	if m.closed.Load() || m.idle.IsSleeping() {
		return
	}

	m.mu.Lock()
	runCtx := m.ctx
	targets := make([]*StealthSession, 0, len(m.sessions))
	for _, ms := range m.sessions {
		if !ms.sess.IsClosed() && !ms.sess.IsDraining() {
			targets = append(targets, ms.sess)
		}
	}
	m.mu.Unlock()

	if runCtx == nil || len(targets) == 0 {
		return
	}

	recentWindow := m.cfg.Stealth.Idle.KeepaliveMin.Duration
	if recentWindow <= 0 {
		recentWindow = irconfig.DefaultKeepaliveMin
	}
	now := m.clock.Now()

	for _, s := range targets {
		sess := s
		lastRxBefore := sess.LastRxAt()
		// If authenticated peer RX data or KCP ACKs were received recently on this
		// session, the session is provably alive — skip intrusive PPING so saturated
		// bulk streams and unidirectional uploads are never falsely killed.
		if !lastRxBefore.IsZero() && now.Sub(lastRxBefore) < recentWindow {
			m.failover.ReportSuccess(sess.Family())
			continue
		}

		rxBefore := sess.BytesRx()
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			pCtx, cancel := context.WithTimeout(runCtx, m.pingTimeout)
			err := sess.Ping(pCtx)
			cancel()
			if runCtx.Err() != nil {
				return
			}
			if err != nil {
				// Re-check whether authenticated peer RX data or wire ACKs arrived while PPING was in flight.
				if !sess.IsClosed() && (sess.BytesRx() > rxBefore || sess.LastRxAt().After(lastRxBefore)) {
					m.failover.ReportSuccess(sess.Family())
					return
				}
				m.handleBrokenSession(sess)
			} else {
				m.failover.ReportSuccess(sess.Family())
			}
		}()
	}
}

func (m *PoolManager) handleFailoverSwitch(newFamily string) {
	if m.closed.Load() || m.idle.IsSleeping() {
		return
	}
	m.mu.Lock()
	var toRotate []*managedSession
	for _, ms := range m.sessions {
		if ms.sess.Family() != newFamily && !ms.rotating {
			ms.rotating = true
			toRotate = append(toRotate, ms)
		}
	}
	m.mu.Unlock()

	for _, ms := range toRotate {
		target := ms
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.rotateSession(target, newFamily)
		}()
	}
}

func (m *PoolManager) defaultProbe(ctx context.Context, family string) error {
	// If we already have a healthy active session on this family, check recent
	// authenticated peer RX activity before issuing an intrusive PPING stream.
	probeInterval := m.cfg.Network.Failover.ProbeInterval.Duration
	if probeInterval <= 0 {
		probeInterval = irconfig.DefaultProbeInterval
	}
	now := m.clock.Now()

	m.mu.Lock()
	var existing *StealthSession
	for _, ms := range m.sessions {
		if ms.sess.Family() == family && !ms.sess.IsClosed() && !ms.sess.IsDraining() {
			if lastRx := ms.sess.LastRxAt(); !lastRx.IsZero() && now.Sub(lastRx) < probeInterval {
				m.mu.Unlock()
				return nil
			}
			if existing == nil {
				existing = ms.sess
			}
		}
	}
	m.mu.Unlock()

	if existing != nil {
		rxBefore := existing.BytesRx()
		lastRxBefore := existing.LastRxAt()
		err := existing.Ping(ctx)
		if err != nil && !existing.IsClosed() && (existing.BytesRx() > rxBefore || existing.LastRxAt().After(lastRxBefore)) {
			return nil
		}
		return err
	}

	// Standby family: dial a temporary probe session, ping, and close gracefully via FIN.
	req, err := m.buildDialRequest(family)
	if err != nil {
		return err
	}
	sess, err := m.dialer.DialSession(ctx, req)
	if err != nil {
		return err
	}
	defer sess.Close()
	return sess.Ping(ctx)
}

func (m *PoolManager) signalMaint() {
	select {
	case m.maintWakeCh <- struct{}{}:
	default:
	}
}

func (m *PoolManager) maintenanceLoop(ctx context.Context) {
	defer m.wg.Done()

	pollInterval := 500 * time.Millisecond
	if rotMin := m.cfg.Pool.RotateMinDuration.Duration; rotMin > 0 && rotMin/4 < pollInterval {
		pollInterval = rotMin / 4
		if pollInterval < 15*time.Millisecond {
			pollInterval = 15 * time.Millisecond
		}
	}

	timer := m.clock.NewTimer(pollInterval)
	defer timer.Stop()

	for {
		nextDelay := m.runMaintenancePass(ctx, pollInterval)
		timer.Reset(nextDelay)

		select {
		case <-ctx.Done():
			return
		case <-m.maintWakeCh:
		case <-timer.C():
		}
	}
}

func (m *PoolManager) runMaintenancePass(ctx context.Context, maxDelay time.Duration) time.Duration {
	now := m.clock.Now()
	sleeping := m.idle.IsSleeping()

	var (
		toRotate     []*managedSession
		toForceClose []*StealthSession
		needFill     int
		nextDelay    = maxDelay
	)

	m.mu.Lock()

	// 1. Clean up dead sessions in m.sessions and expired draining sessions.
	alive := m.sessions[:0]
	for _, ms := range m.sessions {
		if ms.sess.IsClosed() {
			toForceClose = append(toForceClose, ms.sess)
			continue
		}
		alive = append(alive, ms)
	}
	m.sessions = alive

	stillDraining := m.draining[:0]
	for _, ms := range m.draining {
		if ms.sess.IsClosed() || ms.sess.ActiveStreams() == 0 || !now.Before(ms.drainDeadline) {
			toForceClose = append(toForceClose, ms.sess)
			continue
		}
		if rem := ms.drainDeadline.Sub(now); rem < nextDelay {
			nextDelay = rem
		}
		stillDraining = append(stillDraining, ms)
	}
	m.draining = stillDraining

	// 2. Check proactive rotation (time expiry or byte budget) when awake.
	if !sleeping && !m.closed.Load() {
		activeFam := m.failover.ActiveFamily()
		for _, ms := range m.sessions {
			if ms.rotating {
				continue
			}
			expired := !now.Before(ms.expiresAt)
			overBytes := ms.maxBytes > 0 && ms.sess.TotalBytes() >= ms.maxBytes
			wrongFamily := ms.sess.Family() != activeFam
			if expired || overBytes || wrongFamily {
				ms.rotating = true
				toRotate = append(toRotate, ms)
				continue
			}
			if rem := ms.expiresAt.Sub(now); rem > 0 && rem < nextDelay {
				nextDelay = rem
			}
		}

		// 3. Reactive / initial pool fill with bounded exponential backoff.
		deficit := m.targetSessions() - (len(m.sessions) + m.inFlightDials)
		if deficit > 0 {
			if m.nextDialAt.IsZero() || !now.Before(m.nextDialAt) {
				needFill = deficit
				m.inFlightDials += needFill
			} else if wait := m.nextDialAt.Sub(now); wait < nextDelay {
				nextDelay = wait
			}
		}
	}

	m.mu.Unlock()

	for _, s := range toForceClose {
		m.recordClosedSessionStats(s)
		_ = s.Close()
	}

	activeFam := m.failover.ActiveFamily()
	for _, ms := range toRotate {
		target := ms
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.rotateSession(target, activeFam)
		}()
	}

	for i := 0; i < needFill; i++ {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.dialReplacementSession(ctx)
		}()
	}

	if nextDelay < 10*time.Millisecond {
		nextDelay = 10 * time.Millisecond
	}
	return nextDelay
}

// rotateSession performs make-before-break proactive rotation for oldMS:
//   1. Dials a replacement session on targetFamily (fresh ephemeral port & fresh IPv6 in CIDR).
//   2. Swaps replacement into m.sessions BEFORE draining oldMS.
//   3. Marks oldMS draining so no new streams land on it, and closes it via FIN once activeStreams == 0.
func (m *PoolManager) rotateSession(oldMS *managedSession, targetFamily string) {
	m.mu.Lock()
	runCtx := m.ctx
	m.mu.Unlock()
	if runCtx == nil || runCtx.Err() != nil || m.closed.Load() || m.idle.IsSleeping() {
		m.clearRotating(oldMS)
		return
	}

	// On proactive rotation in "auto" mode, rate-limit tls13_real recovery retries with a 15m
	// atomic cooldown so at most 1 rotating session probes tls13_real per window.
	retryTLS13 := m.allowTLS13RecoveryRetry()
	newMS, err := m.dialManagedSessionWithProbe(runCtx, targetFamily, retryTLS13)
	if err != nil {
		m.mu.Lock()
		oldMS.rotating = false
		delay := m.recordDialFailureLocked()
		oldMS.expiresAt = m.clock.Now().Add(delay)
		m.mu.Unlock()
		m.failover.ReportFailure(targetFamily)
		m.signalMaint()
		return
	}

	now := m.clock.Now()
	var oldRemoved bool
	m.mu.Lock()
	if m.closed.Load() || m.idle.IsSleeping() {
		m.mu.Unlock()
		_ = newMS.sess.Close()
		return
	}
	m.backoffFailures = 0
	m.nextDialAt = time.Time{}

	for i, cur := range m.sessions {
		if cur == oldMS {
			m.sessions[i] = newMS
			oldRemoved = true
			break
		}
	}
	if !oldRemoved {
		// Old session was already removed concurrently (e.g. broke while rotating).
		if len(m.sessions) < m.targetSessions() {
			m.sessions = append(m.sessions, newMS)
		} else {
			m.mu.Unlock()
			_ = newMS.sess.Close()
			return
		}
	} else {
		oldMS.drainDeadline = now.Add(m.drainTimeout)
		m.draining = append(m.draining, oldMS)
	}
	m.mu.Unlock()

	m.totalRotations.Add(1)
	m.failover.ReportSuccess(targetFamily)

	if oldRemoved {
		// Mark draining outside m.mu; if ActiveStreams() == 0, onSessionDrained closes via FIN immediately.
		oldMS.sess.SetDraining(true)
	}
	m.signalMaint()
}

func (m *PoolManager) clearRotating(ms *managedSession) {
	m.mu.Lock()
	ms.rotating = false
	m.mu.Unlock()
}

func (m *PoolManager) dialReplacementSession(ctx context.Context) {
	fam := m.failover.ActiveFamily()
	ms, err := m.dialManagedSession(ctx, fam)
	dialedFam := fam
	usedFallback := false

	if err != nil && ctx.Err() == nil && !m.closed.Load() && !m.idle.IsSleeping() {
		if altFam := m.failover.AlternateFamily(fam); altFam != "" && (fam == m.failover.BackupFamily() || m.sessionCount() == 0) {
			m.failover.ReportFailure(fam)
			altMS, altErr := m.dialManagedSession(ctx, altFam)
			if altErr == nil {
				ms = altMS
				err = nil
				dialedFam = altFam
				usedFallback = true
			} else {
				err = altErr
				dialedFam = altFam
			}
		}
	}

	m.mu.Lock()
	m.inFlightDials--
	if err != nil {
		m.recordDialFailureLocked()
		m.mu.Unlock()
		m.failover.ReportFailure(dialedFam)
		m.signalMaint()
		return
	}
	if m.closed.Load() || m.idle.IsSleeping() || len(m.sessions) >= m.targetSessions() {
		m.mu.Unlock()
		_ = ms.sess.Close()
		return
	}
	m.backoffFailures = 0
	m.nextDialAt = time.Time{}
	m.sessions = append(m.sessions, ms)
	m.mu.Unlock()

	if usedFallback {
		m.failover.SwitchImmediate(dialedFam)
	}
	m.failover.ReportSuccess(dialedFam)
	m.signalMaint()
}

// recordDialFailureLocked computes bounded exponential backoff with ±25% jitter.
func (m *PoolManager) recordDialFailureLocked() time.Duration {
	m.backoffFailures++
	shift := m.backoffFailures - 1
	if shift > 16 {
		shift = 16
	}
	delay := m.backoffMin << shift
	if delay > m.backoffMax || delay <= 0 {
		delay = m.backoffMax
	}
	// Apply ±25% jitter: factor in [0.75, 1.25)
	jittered := time.Duration(float64(delay) * (0.75 + 0.5*m.randFloat()))
	if jittered < m.backoffMin/2 {
		jittered = m.backoffMin / 2
	}
	m.nextDialAt = m.clock.Now().Add(jittered)
	return jittered
}

// RandomIPv6InCIDR returns a cryptographically random unicast IPv6 address inside
// prefix, avoiding the all-zeros network/subnet-router anycast address (host ID 0),
// low router/gateway address (host ID 1), and reserved top-128 subnet anycast range.
func RandomIPv6InCIDR(prefix netip.Prefix) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return netip.Addr{}, fmt.Errorf("%w: %q", ErrInvalidIPv6CIDR, prefix.String())
	}
	pfx := prefix.Masked()
	bits := pfx.Bits()
	base := pfx.Addr().As16()

	if bits == 128 {
		return pfx.Addr(), nil
	}
	if bits == 127 {
		out := base
		out[15] |= 0x01
		return netip.AddrFrom16(out), nil
	}

	fullBytes := bits / 8
	remBits := bits % 8
	var topMask byte
	if remBits > 0 {
		topMask = byte(0xFF << (8 - remBits))
	}

	for attempt := 0; attempt < 128; attempt++ {
		var rnd [16]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return netip.Addr{}, fmt.Errorf("pool: crypto/rand failed: %w", err)
		}

		var out [16]byte
		copy(out[:], base[:])
		if remBits > 0 {
			out[fullBytes] = (base[fullBytes] & topMask) | (rnd[fullBytes] &^ topMask)
			copy(out[fullBytes+1:], rnd[fullBytes+1:])
		} else {
			copy(out[fullBytes:], rnd[fullBytes:])
		}

		// Extract host-only bits to reject ::0, ::1, and RFC 2526 reserved anycast tail.
		var host [16]byte
		if remBits > 0 {
			host[fullBytes] = out[fullBytes] &^ topMask
			copy(host[fullBytes+1:], out[fullBytes+1:])
		} else {
			copy(host[fullBytes:], out[fullBytes:])
		}

		if isReservedIPv6Host(host, bits) {
			continue
		}
		addr := netip.AddrFrom16(out)
		if pfx.Contains(addr) {
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("pool: failed to sample non-reserved IPv6 in %s", pfx.String())
}

func isReservedIPv6Host(host [16]byte, prefixBits int) bool {
	// Check host ID == 0 (::0) or host ID == 1 (::1).
	allZeroPrefix := true
	for i := 0; i < 15; i++ {
		if host[i] != 0 {
			allZeroPrefix = false
			break
		}
	}
	if allZeroPrefix && (host[15] == 0 || host[15] == 1) {
		return true
	}

	// For /64.. /120, also avoid RFC 2526 reserved subnet anycast top 128 addresses
	// (host bytes all 0xFF except lowest byte >= 0x80).
	if prefixBits <= 120 {
		fullBytes := prefixBits / 8
		remBits := prefixBits % 8
		topFF := true
		if remBits > 0 {
			hostMask := byte(0xFF >> remBits)
			if host[fullBytes] != hostMask {
				topFF = false
			}
			for i := fullBytes + 1; i < 15 && topFF; i++ {
				if host[i] != 0xFF {
					topFF = false
				}
			}
		} else {
			for i := fullBytes; i < 15; i++ {
				if host[i] != 0xFF {
					topFF = false
					break
				}
			}
		}
		if topFF && host[15] >= 0x80 {
			return true
		}
	}
	return false
}

func cryptoRandFloat64() float64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	// 53 bits of uniform precision in [0.0, 1.0)
	v := binary.BigEndian.Uint64(b[:]) >> 11
	return float64(v) / float64(1<<53)
}

// SnapshotForFamily returns a cloned LinkSnapshot whose top-level InterfaceName,
// InterfaceIndex, and LocalMAC match the selected address family ("ipv6" or "ipv4").
// This ensures split-NIC dual-stack hosts (e.g. IPv4 on ens192, IPv6 on ens224)
// open libpcap handles on the exact per-family NIC.
func SnapshotForFamily(snap netdisc.LinkSnapshot, family string) netdisc.LinkSnapshot {
	cp := snap.Clone()
	var fam *netdisc.FamilyInfo
	switch family {
	case FamilyIPv6:
		fam = cp.IPv6
	case FamilyIPv4:
		fam = cp.IPv4
	}
	if fam != nil {
		if fam.InterfaceName != "" {
			cp.InterfaceName = fam.InterfaceName
		}
		if fam.InterfaceIndex != 0 {
			cp.InterfaceIndex = fam.InterfaceIndex
		}
		if len(fam.LocalMAC) > 0 {
			cp.LocalMAC = append([]byte(nil), fam.LocalMAC...)
		}
	}
	return cp
}

type snapshotUpdater interface {
	UpdateSnapshot(netdisc.LinkSnapshot)
}

type snapshotSub struct {
	family  string
	updater snapshotUpdater
}

type trackedRawTransport struct {
	wire.RawTransport
	onClose   func()
	closeOnce sync.Once
}

func (t *trackedRawTransport) Close() error {
	var err error
	t.closeOnce.Do(func() {
		if t.onClose != nil {
			t.onClose()
		}
		err = t.RawTransport.Close()
	})
	return err
}

// PcapSessionDialerOptions configures the production Linux PcapTransport SessionDialer.
type PcapSessionDialerOptions struct {
	Config                  *irconfig.Config
	InitialSnapshot         netdisc.LinkSnapshot
	SnapshotUpdates         <-chan netdisc.LinkSnapshot
	IfaceMTU                int
	RootCAs                 *x509.CertPool
	HandshakeTimeout        time.Duration
	AutoTLSHandshakeTimeout time.Duration
}

// PcapSessionDialer is the production Linux SessionDialer creating per-session
// wire.PcapTransport (with fresh ephemeral source port + optional rotated IPv6 in CIDR)
// + wire.DialAutoStealthPacketConn + KCP (BlockCrypt=nil) + smux v2.
type PcapSessionDialer struct {
	cfg       *irconfig.Config
	psk       []byte
	ifaceMTU  int
	rootCAs   *x509.CertPool
	hsTO      time.Duration
	autoTLSTO time.Duration

	snapMu    sync.RWMutex
	curSnap   netdisc.LinkSnapshot
	subs      map[uint64]snapshotSub
	nextSubID uint64

	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewPcapSessionDialer constructs a production Linux SessionDialer backed by libpcap.
func NewPcapSessionDialer(opts PcapSessionDialerOptions) (*PcapSessionDialer, error) {
	if opts.Config == nil {
		return nil, errors.New("pool: nil config")
	}
	psk, err := opts.Config.Stealth.DecodePSK()
	if err != nil {
		return nil, fmt.Errorf("pool: decode psk: %w", err)
	}
	d := &PcapSessionDialer{
		cfg:       opts.Config,
		psk:       psk,
		ifaceMTU:  opts.IfaceMTU,
		rootCAs:   opts.RootCAs,
		hsTO:      opts.HandshakeTimeout,
		autoTLSTO: opts.AutoTLSHandshakeTimeout,
		curSnap:   opts.InitialSnapshot.Clone(),
		subs:      make(map[uint64]snapshotSub),
		stopCh:    make(chan struct{}),
	}
	if opts.SnapshotUpdates != nil {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			for {
				select {
				case <-d.stopCh:
					return
				case snap, ok := <-opts.SnapshotUpdates:
					if !ok {
						return
					}
					d.UpdateSnapshot(snap)
				}
			}
		}()
	}
	return d, nil
}

// Close stops the background SnapshotUpdates reader cleanly without requiring
// callers to close the SnapshotUpdates channel first.
func (d *PcapSessionDialer) Close() error {
	d.closeOnce.Do(func() {
		close(d.stopCh)
		d.wg.Wait()
	})
	return nil
}

// UpdateSnapshot atomically updates the LinkSnapshot used for newly dialed sessions
// and fans out per-family snapshot updates to all active PcapTransports.
func (d *PcapSessionDialer) UpdateSnapshot(snap netdisc.LinkSnapshot) {
	cp := snap.Clone()
	d.snapMu.Lock()
	d.curSnap = cp
	targets := make([]snapshotSub, 0, len(d.subs))
	for _, sub := range d.subs {
		targets = append(targets, sub)
	}
	d.snapMu.Unlock()

	for _, sub := range targets {
		sub.updater.UpdateSnapshot(SnapshotForFamily(cp, sub.family))
	}
}

func (d *PcapSessionDialer) registerSnapshotSub(family string, u snapshotUpdater) func() {
	d.snapMu.Lock()
	d.nextSubID++
	id := d.nextSubID
	d.subs[id] = snapshotSub{family: family, updater: u}
	d.snapMu.Unlock()

	return func() {
		d.snapMu.Lock()
		delete(d.subs, id)
		d.snapMu.Unlock()
	}
}

// DialSubflow opens a fresh AF_PACKET RawTransport + StealthPacketConn suitable for
// attaching as a secondary Active-Active Multi-Path subflow to an existing StealthSession.
func (d *PcapSessionDialer) DialSubflow(ctx context.Context, req DialRequest) (net.PacketConn, error) {
	return d.dialStealthPacketConn(ctx, req)
}

func (d *PcapSessionDialer) dialStealthPacketConn(ctx context.Context, req DialRequest) (*wire.StealthPacketConn, error) {
	d.snapMu.RLock()
	snap := SnapshotForFamily(d.curSnap, req.Family)
	d.snapMu.RUnlock()

	filterOpts := bpf.FromConfig(d.cfg)
	// Narrow BPF filter strictly to the family being dialed for this session.
	if req.Family == FamilyIPv6 {
		filterOpts.PeerIPv4 = ""
	} else if req.Family == FamilyIPv4 {
		filterOpts.PeerIPv6 = ""
		filterOpts.IPv6RotationCIDR = ""
	}

	stealthMode := req.StealthMode
	if stealthMode == "" {
		stealthMode = d.cfg.Stealth.Mode
	}

	attemptIdx := 0
	newTransport := func() (wire.RawTransport, error) {
		localPort := req.LocalPort
		if attemptIdx > 0 {
			// Always allocate a fresh ephemeral port on auto fallback to stateless_psk.
			localPort = 0
		}
		attemptIdx++
		rawTransport, err := wire.NewPcapTransport(wire.PcapTransportOptions{
			InitialSnapshot: snap,
			FilterOptions:   filterOpts,
			LocalIP:         req.LocalIP,
			LocalPort:       localPort, // 0 => random ephemeral port
			PreferIPv6:      req.Family == FamilyIPv6,
		})
		if err != nil {
			return nil, fmt.Errorf("pool: open pcap transport (%s): %w", req.Family, err)
		}
		unsub := d.registerSnapshotSub(req.Family, rawTransport)
		return &trackedRawTransport{
			RawTransport: rawTransport,
			onClose:      unsub,
		}, nil
	}

	params, err := d.cfg.Transport.ResolveKCPParams()
	if err != nil {
		return nil, fmt.Errorf("pool: resolve KCP params: %w", err)
	}

	return wire.DialAutoStealthPacketConn(ctx, newTransport, wire.ClientConnOptions{
		RemoteAddr:  req.RemoteAddr,
		IfaceMTU:    d.ifaceMTU,
		BaseMTUIPv4: d.cfg.Network.MTUIPv4,
		BaseMTUIPv6: d.cfg.Network.MTUIPv6,
		StealthMode: stealthMode,
		Profile:     d.cfg.Transport.Profile,
		TLS: tls13.ClientOptions{
			SNI:         d.cfg.Stealth.SNI,
			Fingerprint: d.cfg.Stealth.UTLSFingerprint,
			Cipher:      d.cfg.Stealth.EffectiveCipher(),
			PSK:         d.psk,
			RootCAs:     d.rootCAs,
		},
		HandshakeTimeout:        d.hsTO,
		AutoTLSHandshakeTimeout: d.autoTLSTO,
		InitialPadPackets:       d.cfg.Stealth.InitialPadPacketsCount(),
		PadMinBytes:             d.cfg.Stealth.PadMinBytes,
		PadMaxBytes:             d.cfg.Stealth.PadMaxBytes,
		RecordCoalesce:          d.cfg.Stealth.EffectiveRecordCoalesce(),
		CoalesceMaxSegments:     d.cfg.Stealth.EffectiveCoalesceMaxSegments(),
		ControlPadMaxBytes:      d.cfg.Stealth.EffectiveControlPadMaxBytes(),
		Pacing:                  BuildPacerOptions(d.cfg, params),
		PLPMTUD:                 BuildPLPMTUDOptions(d.cfg),
		Desync:                  BuildDesyncConfig(d.cfg, req.DesyncStrategy),
	})
}

// DialSession opens a fresh AF_PACKET RawTransport on the exact per-family NIC,
// executes Shadow TCP + uTLS 1.3 (or stateless_psk) handshake, and wraps the established
// StealthPacketConn in a v2 irproto or legacy KCP+smux StealthSession.
func (d *PcapSessionDialer) DialSession(ctx context.Context, req DialRequest) (*StealthSession, error) {
	pktConn, err := d.dialStealthPacketConn(ctx, req)
	if err != nil {
		return nil, err
	}

	sess, err := NewClientSession(pktConn, ClientSessionOptions{
		ID:         req.SessionID,
		Family:     req.Family,
		RemoteAddr: req.RemoteAddr,
		IfaceMTU:   d.ifaceMTU,
		Config:     d.cfg,
	})
	if err != nil {
		_ = pktConn.Close()
		return nil, err
	}
	return sess, nil
}
