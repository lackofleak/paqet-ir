package pool

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/bridge"
	"paqet/internal/irconfig"
	"paqet/internal/protocol"
	"paqet/internal/stealth/desync"
	"paqet/internal/stealth/record"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/wire"
	"paqet/internal/tnet"
	"paqet/internal/transport/irproto"
)

const (
	// DatagramEnvelopeHeaderLen is the compact 4-byte flowID prefix inside FlagDatagram records:
	// [flowID: 4B big-endian][udpPayload].
	DatagramEnvelopeHeaderLen = 4
	datagramFlowRxQueueLen    = 256
)

const (
	// FamilyIPv6 and FamilyIPv4 identify the active address family.
	FamilyIPv6 = irconfig.ModeIPv6
	FamilyIPv4 = irconfig.ModeIPv4

	// halfCloseStream wire framing: [type(1B)][len(2B big-endian)][payload].
	hcFrameData byte = 0x01
	hcFrameFIN  byte = 0x02

	maxHalfCloseChunk = 32 * 1024 // 32 KiB per DATA frame
	hcHeaderLen       = 3

	minSafeKCPMTU = 256

	defaultSmuxBuf   = 4 * 1024 * 1024
	defaultStreamBuf = 1 * 1024 * 1024
)

var (
	ErrSessionClosed  = errors.New("pool: stealth session closed")
	ErrSessionDrain   = errors.New("pool: stealth session draining")
	ErrInvalidFrame   = errors.New("pool: invalid half-close stream frame")
	ErrInvalidProto   = errors.New("pool: unsupported stream protocol")
	ErrPingMismatch   = errors.New("pool: unexpected response to PPING")
)

// MaxPayloadQuerier is implemented by wire.StealthPacketConn to expose the
// exact single-segment KCP payload ceiling for an established flow.
type MaxPayloadQuerier interface {
	MaxKCPPayload(remote netip.AddrPort) int
}

// FlowLocalAddrQuerier is optionally implemented by dual-stack PacketConns
// (such as *wire.StealthPacketConn) to expose the per-flow local IP:port.
type FlowLocalAddrQuerier interface {
	FlowLocalAddr(remote netip.AddrPort) (netip.AddrPort, bool)
}

// FlowLastRxQuerier is optionally implemented by StealthPacketConn to expose
// the timestamp of the most recent AEAD-authenticated RX record (including KCP ACKs).
type FlowLastRxQuerier interface {
	FlowLastRxAt(remote netip.AddrPort) time.Time
}

// StealthModeQuerier is optionally implemented by StealthPacketConn to report
// the active stealth wire mode ("tls13_real" or "stateless_psk").
type StealthModeQuerier interface {
	ActiveStealthMode() string
}

// DesyncStrategyQuerier is optionally implemented by StealthPacketConn to report
// the active raw-packet desync strategy ("none", "split_disorder", "ttl_poison", or "custom_flags").
type DesyncStrategyQuerier interface {
	ActiveDesyncStrategy() string
}

// BuildDesyncConfig constructs a desync.Config from cfg with an optional strategy override.
func BuildDesyncConfig(cfg *irconfig.Config, strategyOverride string) desync.Config {
	if cfg == nil {
		return desync.Config{Strategy: strategyOverride}
	}
	d := cfg.Stealth.Desync
	strat := strategyOverride
	if strat == "" {
		strat = d.EffectiveStrategy()
	}
	var schedule []string
	if len(d.FlagSchedule) > 0 {
		schedule = append([]string(nil), d.FlagSchedule...)
	}
	return desync.Config{
		Strategy:     strat,
		PoisonTTL:    uint8(d.EffectivePoisonTTL()),
		PoisonMode:   d.EffectivePoisonMode(),
		SplitOffset:  d.SplitOffset,
		FlagSchedule: schedule,
	}
}

// FlowStealthModeQuerier is optionally implemented by server StealthPacketConn
// to report the per-flow stealth wire mode ("tls13_real" or "stateless_psk").
type FlowStealthModeQuerier interface {
	FlowStealthMode(remote netip.AddrPort) string
}

// WireStatsQuerier is optionally implemented by StealthPacketConn to expose
// real-time wire-efficiency, pacing, and UDP datagram bypass counters.
type WireStatsQuerier interface {
	WireStats() wire.WireStats
}

// DatagramPacketConn is optionally implemented by StealthPacketConn to send and
// receive unreliable FlagDatagram bypass packets outside KCP/smux.
type DatagramPacketConn interface {
	WriteDatagramTo(p []byte, addr net.Addr) (int, error)
	SetDatagramHandler(fn func(remote netip.AddrPort, payload []byte))
}

// MTUChangeRegistrar is optionally implemented by StealthPacketConn to notify
// KCP sessions when RFC 8899 PLPMTUD raises or snaps back a flow's payload MTU.
type MTUChangeRegistrar interface {
	SetMTUChangeHandler(fn func(remote netip.AddrPort, newPayloadMTU int))
}

// FlowPacerQuerier is optionally implemented by StealthPacketConn to expose the
// flow's adaptive Pacer so KCP input writes can be smoothed harmoniously.
type FlowPacerQuerier interface {
	FlowPacer(remote netip.AddrPort) *wire.Pacer
}

// BuildPacerOptions builds wire.PacerOptions from cfg and resolved KCP params.
// When transport.engine is "v2" (default), irproto performs native BBR per-packet pacing
// internally, so the legacy KCP wire.Pacer on StealthPacketConn is disabled to avoid double-pacing.
func BuildPacerOptions(cfg *irconfig.Config, params irconfig.KCPParams) wire.PacerOptions {
	if cfg == nil {
		return wire.PacerOptions{}
	}
	if cfg.Transport.EffectiveEngine() == irconfig.EngineV2 {
		return wire.PacerOptions{Enabled: false}
	}
	return wire.PacerOptions{
		Enabled:         cfg.Transport.PacingEnabledValue(),
		Profile:         cfg.Transport.Profile,
		StealthMode:     cfg.Stealth.Mode,
		MaxRateMbps:     cfg.Transport.MaxRateMbps,
		MinSurvivalMbps: cfg.Transport.MinSurvivalMbps,
		FECEnabled:      params.DataShards > 0 && params.ParityShards > 0,
	}
}

// BuildIRProtoConfig constructs an irproto.Config from cfg and computed payload MTU.
func BuildIRProtoConfig(cfg *irconfig.Config, mtu int) irproto.Config {
	if cfg == nil {
		return irproto.Config{
			Profile:       irconfig.ProfileBalanced,
			MaxPacketSize: mtu,
			PacingEnabled: true,
		}
	}
	var pathSecret []byte
	if psk, err := cfg.Stealth.DecodePSK(); err == nil && len(psk) > 0 {
		pathSecret = psk
	}
	return irproto.Config{
		Profile:          cfg.Transport.Profile,
		MaxPacketSize:    mtu,
		PacingEnabled:    cfg.Transport.PacingEnabledValue(),
		MaxRateMbps:      cfg.Transport.MaxRateMbps,
		MinSurvivalMbps:  cfg.Transport.MinSurvivalMbps,
		MultipathMode:    cfg.Network.Multipath.EffectiveMode(),
		PathAuthSecret:   pathSecret,
		CoalesceMaxBatch: cfg.Stealth.EffectiveCoalesceMaxSegments(),
	}
}

// BuildPLPMTUDOptions builds wire.PLPMTUDOptions from cfg (auto-disabled in rescue profile).
func BuildPLPMTUDOptions(cfg *irconfig.Config) wire.PLPMTUDOptions {
	if cfg == nil {
		return wire.PLPMTUDOptions{}
	}
	return wire.PLPMTUDOptions{
		Enabled: cfg.Transport.PLPMTUDEnabledValue(),
		Profile: cfg.Transport.Profile,
	}
}

// PathStats exposes live per-subflow telemetry for PoolStats, ServerStats, and GET /status.
type PathStats struct {
	SessionID string
	PathID    uint8
	Family    string
	SRTTMs    float64
	LossRate  float64
	BtlBwMbps float64
	TxPackets uint64
	Degraded  bool
}

// SessionStats is a point-in-time snapshot of one stealth transport session (v2 irproto or legacy_kcp).
type SessionStats struct {
	ID             string
	Engine         string
	Family         string
	StealthMode    string
	LocalAddr      string
	RemoteAddr     string
	CreatedAt      time.Time
	AgeSec         float64
	Draining       bool
	ActiveStreams  int
	ActiveMTU      int
	BytesTx        uint64
	BytesRx        uint64
	RTTMs          int64
	BtlBwMbps      float64
	SRTTMs         float64
	LossRate       float64
	FECRatio       float64
	RetransmitRate float64
	ActivePaths    int
	PathStats      []PathStats
}

func configuredBaseMTU(cfg *irconfig.Config, activeFamily string) int {
	if cfg == nil {
		return 0
	}
	switch activeFamily {
	case FamilyIPv6:
		return cfg.Network.MTUIPv6
	case FamilyIPv4:
		return cfg.Network.MTUIPv4
	default:
		if cfg.Network.Mode == irconfig.ModeIPv6 || (cfg.Network.Mode == irconfig.ModeDual && cfg.Network.PreferIPv6Enabled()) {
			return cfg.Network.MTUIPv6
		}
		return cfg.Network.MTUIPv4
	}
}

// ComputeKCPMTU computes the exact KCP MTU from the wire layer's MaxKCPPayload
// (which already accounts for IPv4/IPv6 + TCP + 12B TS opts + 5B TLS hdr +
// 16B AEAD tag + 3B inner envelope), configured mtu_ipv4/mtu_ipv6, and initial
// padding headroom (pad_min_bytes when initial_pad_packets > 0).
//
// Note: kcp.UDPSession.SetMtu(mtu) subtracts FEC header size internally, so
// callers pass the returned value directly to SetMtu without double-subtracting.
func ComputeKCPMTU(cfg *irconfig.Config, pktConn net.PacketConn, remote netip.AddrPort, ifaceMTU int) int {
	remAddr := remote.Addr().Unmap()
	isV6 := remAddr.IsValid() && remAddr.Is6()

	wireMax := 0
	if q, ok := pktConn.(MaxPayloadQuerier); ok && remote.IsValid() {
		wireMax = q.MaxKCPPayload(remote)
	}
	if wireMax <= 0 {
		mtu := ifaceMTU
		if mtu <= 0 {
			mtu = tcpstate.DefaultIfaceMTU
		}
		ipHdr := 20
		if isV6 {
			ipHdr = 40
		}
		effMSS := mtu - ipHdr - 20 - tcpstate.DataOptionsLen
		wireMax = effMSS - record.TotalOverhead
	}
	if wireMax <= 0 {
		wireMax = minSafeKCPMTU
	}

	padHeadroom := 0
	if cfg != nil && cfg.Stealth.InitialPadPacketsCount() > 0 && cfg.Stealth.PadMinBytes > 0 {
		padHeadroom = cfg.Stealth.PadMinBytes
	}

	maxFromWire := wireMax - padHeadroom
	if maxFromWire < minSafeKCPMTU {
		if wireMax < minSafeKCPMTU {
			maxFromWire = wireMax
		} else {
			maxFromWire = minSafeKCPMTU
		}
	}

	mtu := maxFromWire
	if cfg != nil {
		cfgMTU := cfg.Network.MTUIPv4
		if isV6 {
			cfgMTU = cfg.Network.MTUIPv6
		}
		if cfgMTU > 0 && cfgMTU < mtu {
			mtu = cfgMTU
		}
	}
	if mtu > wireMax {
		mtu = wireMax
	}
	return mtu
}

// ApplyKCPParams configures a KCP UDPSession with Iran-tuned parameters, synced MTU,
// stream mode, immediate write flushing, ACKNoDelay, and DSCP=0 stealth fidelity.
func ApplyKCPParams(sess *kcp.UDPSession, params irconfig.KCPParams, mtu int) {
	if sess == nil {
		return
	}
	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	sess.SetNoDelay(params.NoDelay, params.Interval, params.Resend, params.NC)
	sess.SetWindowSize(params.SndWnd, params.RcvWnd)
	sess.SetACKNoDelay(params.ACKNoDelay)
	sess.SetDSCP(0)
	if mtu > 0 {
		sess.SetMtu(mtu)
	}
}

// BuildSmuxConfig constructs a smux v2 configuration matching the resolved KCPParams
// and Zero-Idle-Chatter settings (disabling smux's fixed metronome when zero_chatter is true).
// MaxStreamBuffer and MaxReceiveBuffer honor KCPParams.StreamBuf and KCPParams.SmuxBuf
// (with BDP-safe fallbacks when unset) so smux v2 immediately advertises a full stream
// window via cmdUPD rather than stalling on its small 64 KiB/256 KiB defaults.
func BuildSmuxConfig(cfg *irconfig.Config, params irconfig.KCPParams) *smux.Config {
	sc := smux.DefaultConfig()
	sc.Version = 2
	sc.MaxFrameSize = 65535

	smuxBuf := params.SmuxBuf
	if smuxBuf <= 0 {
		smuxBuf = defaultSmuxBuf
	}
	if smuxBuf > math.MaxInt32 {
		smuxBuf = math.MaxInt32
	}

	streamBuf := params.StreamBuf
	if streamBuf <= 0 {
		streamBuf = defaultStreamBuf
	}
	if streamBuf > math.MaxInt32 {
		streamBuf = math.MaxInt32
	}

	if streamBuf > smuxBuf {
		smuxBuf = streamBuf
	}
	sc.MaxReceiveBuffer = smuxBuf
	sc.MaxStreamBuffer = streamBuf

	zeroChatter := true
	if cfg != nil {
		zeroChatter = cfg.Stealth.Idle.ZeroChatterEnabled()
	}
	if zeroChatter {
		sc.KeepAliveDisabled = true
	} else {
		ka := irconfig.DefaultKeepaliveMin
		if cfg != nil && cfg.Stealth.Idle.KeepaliveMin.Duration > 0 {
			ka = cfg.Stealth.Idle.KeepaliveMin.Duration
		}
		sc.KeepAliveDisabled = false
		sc.KeepAliveInterval = ka
		if sc.KeepAliveTimeout < 3*ka {
			sc.KeepAliveTimeout = 3 * ka
		}
	}
	return sc
}

// countingRWC wraps kcp.UDPSession to count all transmitted and received bytes
// across the KCP<->smux boundary with zero extra allocations, track last RX time,
// and harmoniously pace payload ingress when adaptive wire pacing is enabled.
type countingRWC struct {
	rwc            io.ReadWriteCloser
	tx             *atomic.Uint64
	rx             *atomic.Uint64
	lastRxNs       *atomic.Int64
	clock          Clock
	pacer          *wire.Pacer
	headroomFactor float64
}

func (c *countingRWC) Read(p []byte) (int, error) {
	n, err := c.rwc.Read(p)
	if n > 0 {
		c.rx.Add(uint64(n))
		if c.lastRxNs != nil && c.clock != nil {
			c.lastRxNs.Store(c.clock.Now().UnixNano())
		}
	}
	return n, err
}

func (c *countingRWC) Write(p []byte) (int, error) {
	if c.pacer != nil && c.pacer.Enabled() && len(p) > 0 {
		// Feed smux frames into KCP in ~8 KiB paced slices so kcp.flush() emits
		// smooth bounded bursts and never stalls kcp.mutex during WriteTo pacing.
		const maxPacedChunk = 8 * 1024
		total := 0
		for len(p) > 0 {
			chunk := p
			if len(chunk) > maxPacedChunk {
				chunk = p[:maxPacedChunk]
			}
			_ = c.pacer.PaceInput(context.Background(), len(chunk), c.headroomFactor)
			n, err := c.rwc.Write(chunk)
			if n > 0 {
				c.tx.Add(uint64(n))
				total += n
			}
			if err != nil {
				return total, err
			}
			p = p[len(chunk):]
		}
		return total, nil
	}
	n, err := c.rwc.Write(p)
	if n > 0 {
		c.tx.Add(uint64(n))
	}
	return n, err
}

func (c *countingRWC) Close() error {
	return c.rwc.Close()
}

// ClientSessionOptions configures wrapping an already-dialed net.PacketConn
// (typically *wire.StealthPacketConn) into a client KCP + smux v2 StealthSession.
type ClientSessionOptions struct {
	ID            string
	Family        string
	RemoteAddr    netip.AddrPort
	IfaceMTU      int
	Config        *irconfig.Config
	Clock         Clock
	OnStreamDelta func(delta int64)
	OnDrained     func(s *StealthSession)
}

// StealthSession wraps a StealthPacketConn under either the Phase 2 native irproto engine
// ("v2", default) or legacy kcp-go + smux v2 ("legacy_kcp"), tracking live metrics, draining
// state, half-close streams, and unreliable UDP datagram bypass flows.
type StealthSession struct {
	id             string
	engine         string
	family         string
	stealthMode    string
	desyncStrategy string
	localAddr      string
	remoteAddr    string
	remoteAP      netip.AddrPort
	remoteUDPAddr *net.UDPAddr
	kcpMTU        atomic.Int32
	subflowMTUCap atomic.Int32
	allowDatagram bool

	pktConn   net.PacketConn
	irConn    *irproto.Conn
	kcpSess   *kcp.UDPSession
	smuxSess  *smux.Session
	ownPkt    bool
	subflowMu sync.Mutex
	subflows  []net.PacketConn
	createdAt time.Time
	clock     Clock

	bytesTx       atomic.Uint64
	bytesRx       atomic.Uint64
	lastRxNs      atomic.Int64
	activeStreams atomic.Int64
	draining      atomic.Bool
	closed        atomic.Bool
	closeOnce     sync.Once

	nextFlowID atomic.Uint32
	dgramMu    sync.RWMutex
	dgramFlows map[uint32]*clientDatagramFlow

	onMu          sync.RWMutex
	onStreamDelta func(delta int64)
	onDrained     func(s *StealthSession)
}

// NewClientSession wraps pktConn (e.g. *wire.StealthPacketConn) in the configured
// transport engine ("v2" native irproto by default, or "legacy_kcp" KCP+smux v2).
func NewClientSession(pktConn net.PacketConn, opts ClientSessionOptions) (*StealthSession, error) {
	if pktConn == nil {
		return nil, errors.New("pool: nil PacketConn")
	}
	if opts.Config == nil {
		return nil, errors.New("pool: nil Config")
	}
	if !opts.RemoteAddr.IsValid() {
		return nil, errors.New("pool: invalid RemoteAddr")
	}

	remAP := netip.AddrPortFrom(opts.RemoteAddr.Addr().Unmap(), opts.RemoteAddr.Port())
	family := opts.Family
	if family == "" {
		if remAP.Addr().Is6() {
			family = FamilyIPv6
		} else {
			family = FamilyIPv4
		}
	}

	clk := opts.Clock
	if clk == nil {
		clk = RealClock{}
	}

	mtu := ComputeKCPMTU(opts.Config, pktConn, remAP, opts.IfaceMTU)
	engine := opts.Config.Transport.EffectiveEngine()

	stealthMode := irconfig.StealthModeTLS13Real
	if q, ok := pktConn.(StealthModeQuerier); ok {
		if m := q.ActiveStealthMode(); m != "" {
			stealthMode = m
		}
	} else if opts.Config.Stealth.Mode == irconfig.StealthModeStatelessPSK {
		stealthMode = irconfig.StealthModeStatelessPSK
	}

	desyncStrategy := irconfig.DesyncStrategyNone
	if q, ok := pktConn.(DesyncStrategyQuerier); ok {
		if ds := q.ActiveDesyncStrategy(); ds != "" {
			desyncStrategy = ds
		}
	} else if s := opts.Config.Stealth.Desync.EffectiveStrategy(); s != "" && s != irconfig.DesyncStrategyAuto {
		desyncStrategy = s
	}

	s := &StealthSession{
		id:             opts.ID,
		engine:         engine,
		family:         family,
		stealthMode:    stealthMode,
		desyncStrategy: desyncStrategy,
		remoteAddr:     remAP.String(),
		remoteAP:      remAP,
		remoteUDPAddr: net.UDPAddrFromAddrPort(remAP),
		allowDatagram: opts.Config.Transport.EffectiveUDPMode() == irconfig.UDPModeDatagram,
		pktConn:       pktConn,
		ownPkt:        true,
		createdAt:     clk.Now(),
		clock:         clk,
		dgramFlows:    make(map[uint32]*clientDatagramFlow),
		onStreamDelta: opts.OnStreamDelta,
		onDrained:     opts.OnDrained,
	}
	s.kcpMTU.Store(int32(mtu))
	if la := pktConn.LocalAddr(); la != nil {
		s.localAddr = la.String()
	}

	if engine == irconfig.EngineV2 {
		irConn, err := irproto.Dial(pktConn, s.remoteUDPAddr, BuildIRProtoConfig(opts.Config, mtu))
		if err != nil {
			return nil, fmt.Errorf("pool: irproto.Dial: %w", err)
		}
		s.irConn = irConn
	} else {
		params, err := opts.Config.Transport.ResolveKCPParams()
		if err != nil {
			return nil, fmt.Errorf("pool: resolve KCP params: %w", err)
		}

		// CRITICAL: BlockCrypt MUST be nil (Phase 2 TLS 1.3 AEAD provides encryption).
		kcpSess, err := kcp.NewConn(remAP.String(), nil, params.DataShards, params.ParityShards, pktConn)
		if err != nil {
			return nil, fmt.Errorf("pool: kcp.NewConn: %w", err)
		}
		ApplyKCPParams(kcpSess, params, mtu)
		s.kcpSess = kcpSess

		smuxCfg := BuildSmuxConfig(opts.Config, params)
		var flowPacer *wire.Pacer
		if q, ok := pktConn.(FlowPacerQuerier); ok {
			flowPacer = q.FlowPacer(remAP)
		}
		headroom := 0.88
		if params.DataShards > 0 && params.ParityShards > 0 {
			headroom = 0.85 * float64(params.DataShards) / float64(params.DataShards+params.ParityShards)
		}
		rwc := &countingRWC{
			rwc:            kcpSess,
			tx:             &s.bytesTx,
			rx:             &s.bytesRx,
			lastRxNs:       &s.lastRxNs,
			clock:          clk,
			pacer:          flowPacer,
			headroomFactor: headroom,
		}
		smuxSess, err := smux.Client(rwc, smuxCfg)
		if err != nil {
			_ = kcpSess.Close()
			return nil, fmt.Errorf("pool: smux.Client: %w", err)
		}
		s.smuxSess = smuxSess
	}

	if dp, ok := pktConn.(DatagramPacketConn); ok {
		dp.SetDatagramHandler(s.handleIncomingDatagram)
	}
	if mr, ok := pktConn.(MTUChangeRegistrar); ok {
		mr.SetMTUChangeHandler(func(remote netip.AddrPort, newPayloadMTU int) {
			if remote == s.remoteAP {
				s.SetKCPMTU(newPayloadMTU)
			}
		})
	}
	return s, nil
}

// newServerIRProtoSession wraps an accepted *irproto.Conn into a server StealthSession.
func newServerIRProtoSession(id string, irConn *irproto.Conn, pktConn net.PacketConn, cfg *irconfig.Config, ifaceMTU int) (*StealthSession, error) {
	remAP, _ := tcpstate.AddrPortFromNetAddr(irConn.RemoteAddr())
	family := FamilyIPv4
	if remAP.IsValid() && remAP.Addr().Is6() {
		family = FamilyIPv6
	}

	mtu := ComputeKCPMTU(cfg, pktConn, remAP, ifaceMTU)
	irConn.SetMaxPacketSize(mtu)

	stealthMode := irconfig.StealthModeTLS13Real
	if q, ok := pktConn.(FlowStealthModeQuerier); ok && remAP.IsValid() {
		if m := q.FlowStealthMode(remAP); m != "" {
			stealthMode = m
		}
	} else if q, ok := pktConn.(StealthModeQuerier); ok {
		if m := q.ActiveStealthMode(); m != "" {
			stealthMode = m
		}
	} else if cfg != nil && cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK {
		stealthMode = irconfig.StealthModeStatelessPSK
	}

	s := &StealthSession{
		id:            id,
		engine:        irconfig.EngineV2,
		family:        family,
		stealthMode:   stealthMode,
		remoteAP:      remAP,
		remoteUDPAddr: net.UDPAddrFromAddrPort(remAP),
		pktConn:       pktConn,
		irConn:        irConn,
		ownPkt:        false, // ServerRunner owns the shared listener pktConn
		createdAt:     time.Now(),
		clock:         RealClock{},
	}
	s.kcpMTU.Store(int32(mtu))
	if q, ok := pktConn.(FlowLocalAddrQuerier); ok && remAP.IsValid() {
		if fl, found := q.FlowLocalAddr(remAP); found {
			s.localAddr = fl.String()
		}
	}
	if s.localAddr == "" {
		if la := pktConn.LocalAddr(); la != nil {
			s.localAddr = la.String()
		}
	}
	if ra := irConn.RemoteAddr(); ra != nil {
		s.remoteAddr = ra.String()
	}
	return s, nil
}

// newServerSession wraps an accepted *kcp.UDPSession in a smux.Server v2 StealthSession.
func newServerSession(id string, kcpSess *kcp.UDPSession, pktConn net.PacketConn, cfg *irconfig.Config, params irconfig.KCPParams, ifaceMTU int) (*StealthSession, error) {
	remAP, _ := tcpstate.AddrPortFromNetAddr(kcpSess.RemoteAddr())
	family := FamilyIPv4
	if remAP.IsValid() && remAP.Addr().Is6() {
		family = FamilyIPv6
	}

	mtu := ComputeKCPMTU(cfg, pktConn, remAP, ifaceMTU)
	ApplyKCPParams(kcpSess, params, mtu)

	stealthMode := irconfig.StealthModeTLS13Real
	if q, ok := pktConn.(FlowStealthModeQuerier); ok && remAP.IsValid() {
		if m := q.FlowStealthMode(remAP); m != "" {
			stealthMode = m
		}
	} else if q, ok := pktConn.(StealthModeQuerier); ok {
		if m := q.ActiveStealthMode(); m != "" {
			stealthMode = m
		}
	} else if cfg != nil && cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK {
		stealthMode = irconfig.StealthModeStatelessPSK
	}

	s := &StealthSession{
		id:            id,
		engine:        irconfig.EngineLegacyKCP,
		family:        family,
		stealthMode:   stealthMode,
		remoteAP:      remAP,
		remoteUDPAddr: net.UDPAddrFromAddrPort(remAP),
		pktConn:       pktConn,
		kcpSess:       kcpSess,
		ownPkt:        false, // ServerRunner owns the shared listener pktConn
		createdAt:     time.Now(),
		clock:         RealClock{},
	}
	s.kcpMTU.Store(int32(mtu))
	if q, ok := pktConn.(FlowLocalAddrQuerier); ok && remAP.IsValid() {
		if fl, found := q.FlowLocalAddr(remAP); found {
			s.localAddr = fl.String()
		}
	}
	if s.localAddr == "" {
		if la := pktConn.LocalAddr(); la != nil {
			s.localAddr = la.String()
		}
	}
	if ra := kcpSess.RemoteAddr(); ra != nil {
		s.remoteAddr = ra.String()
	}

	smuxCfg := BuildSmuxConfig(cfg, params)
	var flowPacer *wire.Pacer
	if q, ok := pktConn.(FlowPacerQuerier); ok && remAP.IsValid() {
		flowPacer = q.FlowPacer(remAP)
	}
	headroom := 0.88
	if params.DataShards > 0 && params.ParityShards > 0 {
		headroom = 0.85 * float64(params.DataShards) / float64(params.DataShards+params.ParityShards)
	}
	rwc := &countingRWC{
		rwc:            kcpSess,
		tx:             &s.bytesTx,
		rx:             &s.bytesRx,
		lastRxNs:       &s.lastRxNs,
		clock:          s.clock,
		pacer:          flowPacer,
		headroomFactor: headroom,
	}
	smuxSess, err := smux.Server(rwc, smuxCfg)
	if err != nil {
		_ = kcpSess.Close()
		return nil, fmt.Errorf("pool: smux.Server: %w", err)
	}
	s.smuxSess = smuxSess
	return s, nil
}

// SetCallbacks installs/updates lifecycle callbacks for stream count changes and drain completion.
func (s *StealthSession) SetCallbacks(onStreamDelta func(delta int64), onDrained func(s *StealthSession)) {
	s.onMu.Lock()
	s.onStreamDelta = onStreamDelta
	s.onDrained = onDrained
	s.onMu.Unlock()
}

func (s *StealthSession) ID() string              { return s.id }
func (s *StealthSession) Engine() string          { return s.engine }
func (s *StealthSession) Family() string          { return s.family }
func (s *StealthSession) StealthMode() string     { return s.stealthMode }
func (s *StealthSession) DesyncStrategy() string  { return s.desyncStrategy }
func (s *StealthSession) LocalAddr() string       { return s.localAddr }
func (s *StealthSession) RemoteAddr() string           { return s.remoteAddr }
func (s *StealthSession) RemoteAddrPort() netip.AddrPort { return s.remoteAP }
func (s *StealthSession) KCPMTU() int { return int(s.kcpMTU.Load()) }

// ActiveMTU returns the live active payload MTU for this session (reflecting RFC 8899
// PLPMTUD step-up or snap-back), falling back to irproto MaxPacketSize or wire flow MTU.
func (s *StealthSession) ActiveMTU() int {
	if mtu := int(s.kcpMTU.Load()); mtu > 0 {
		return mtu
	}
	if s.irConn != nil {
		if m := s.irConn.Stats().MaxPacketSize; m > 0 {
			return m
		}
	}
	if q, ok := s.pktConn.(MaxPayloadQuerier); ok && s.remoteAP.IsValid() {
		if m := q.MaxKCPPayload(s.remoteAP); m > 0 {
			return m
		}
	}
	return 0
}
func (s *StealthSession) IRProtoConn() *irproto.Conn     { return s.irConn }

// AttachSubflow securely attaches an additional PacketConn subflow (e.g., a rotated IPv6 /64
// address or bonded IPv4 path) to this v2 irproto session via the HMAC-authenticated PathAttach handshake.
func (s *StealthSession) AttachSubflow(ctx context.Context, pktConn net.PacketConn, remoteAddr netip.AddrPort, family string) (uint8, error) {
	if s.closed.Load() {
		return 0, ErrSessionClosed
	}
	if s.irConn == nil {
		return 0, errors.New("pool: AttachSubflow requires v2 irproto engine")
	}
	if pktConn == nil || !remoteAddr.IsValid() {
		return 0, errors.New("pool: invalid subflow PacketConn or remoteAddr")
	}
	remAP := netip.AddrPortFrom(remoteAddr.Addr().Unmap(), remoteAddr.Port())
	if family == "" {
		if remAP.Addr().Is6() {
			family = FamilyIPv6
		} else {
			family = FamilyIPv4
		}
	}
	pathID, err := s.irConn.AttachPath(ctx, pktConn, net.UDPAddrFromAddrPort(remAP), family)
	if err != nil {
		return 0, err
	}

	s.subflowMu.Lock()
	if s.closed.Load() {
		s.subflowMu.Unlock()
		_ = pktConn.Close()
		return 0, ErrSessionClosed
	}
	s.subflows = append(s.subflows, pktConn)
	// Clamp session MTU ceiling to the minimum wire payload capacity across primary + all subflows
	// (prevents IPv4 PLPMTUD from raising irproto MaxPacketSize above an attached IPv6 subflow's MSS!).
	subMax := 0
	if q, ok := pktConn.(MaxPayloadQuerier); ok {
		subMax = q.MaxKCPPayload(remAP)
	}
	if subMax > 0 {
		curCap := int(s.subflowMTUCap.Load())
		if curCap == 0 || subMax < curCap {
			s.subflowMTUCap.Store(int32(subMax))
		}
	}
	s.subflowMu.Unlock()

	if subMax > 0 && s.KCPMTU() > subMax {
		s.SetKCPMTU(subMax)
	}

	if mr, ok := pktConn.(MTUChangeRegistrar); ok {
		mr.SetMTUChangeHandler(func(remote netip.AddrPort, newPayloadMTU int) {
			if remote == remAP && newPayloadMTU > 0 {
				if newPayloadMTU < s.KCPMTU() {
					s.SetKCPMTU(newPayloadMTU)
				}
			}
		})
	}
	return pathID, nil
}

// SetKCPMTU dynamically updates the live session payload MTU (irproto or legacy KCP)
// when RFC 8899 PLPMTUD confirms a larger path MTU or snaps back on blackhole detection.
func (s *StealthSession) SetKCPMTU(mtu int) {
	if mtu < minSafeKCPMTU || s.closed.Load() {
		return
	}
	if capMTU := int(s.subflowMTUCap.Load()); capMTU > 0 && mtu > capMTU {
		mtu = capMTU
	}
	if s.irConn != nil {
		s.irConn.SetMaxPacketSize(mtu)
		s.kcpMTU.Store(int32(mtu))
		return
	}
	if s.kcpSess == nil {
		return
	}
	if s.kcpSess.SetMtu(mtu) {
		s.kcpMTU.Store(int32(mtu))
	}
}

// WireStats returns the underlying StealthPacketConn's wire-layer telemetry (aggregated
// across primary + any attached multipath subflows), augmented with irproto TX packets.
func (s *StealthSession) WireStats() wire.WireStats {
	var ws wire.WireStats
	if s.pktConn != nil {
		if q, ok := s.pktConn.(WireStatsQuerier); ok {
			ws = q.WireStats()
		}
	}
	s.subflowMu.Lock()
	subs := append([]net.PacketConn(nil), s.subflows...)
	s.subflowMu.Unlock()
	for _, pc := range subs {
		if q, ok := pc.(WireStatsQuerier); ok {
			sw := q.WireStats()
			ws.TxWireBytes += sw.TxWireBytes
			ws.PacedPackets += sw.PacedPackets
			ws.UDPBypassPackets += sw.UDPBypassPackets
			ws.CoalescedRecords += sw.CoalescedRecords
			ws.BatchedSendCalls += sw.BatchedSendCalls
			ws.BatchedSegments += sw.BatchedSegments
		}
	}
	if s.irConn != nil && ws.PacedPackets == 0 {
		ws.PacedPackets = s.irConn.Stats().TxPackets
	}
	return ws
}

// MaxDatagramPayload returns the maximum single UDP payload that fits inside an
// unreliable FlagDatagram bypass record (accounting for the 4-byte flowID envelope).
func (s *StealthSession) MaxDatagramPayload() int {
	wireMax := int(s.kcpMTU.Load())
	if q, ok := s.pktConn.(MaxPayloadQuerier); ok && s.remoteAP.IsValid() {
		if m := q.MaxKCPPayload(s.remoteAP); m > 0 {
			wireMax = m
		}
	}
	if wireMax <= DatagramEnvelopeHeaderLen {
		return 0
	}
	return wireMax - DatagramEnvelopeHeaderLen
}
func (s *StealthSession) CreatedAt() time.Time    { return s.createdAt }
func (s *StealthSession) ActiveStreams() int64    { return s.activeStreams.Load() }
func (s *StealthSession) BytesTx() uint64 {
	total := s.bytesTx.Load()
	if s.irConn != nil {
		total += s.irConn.Stats().AppBytesTx
	}
	return total
}
func (s *StealthSession) BytesRx() uint64 {
	total := s.bytesRx.Load()
	if s.irConn != nil {
		total += s.irConn.Stats().AppBytesRx
	}
	return total
}
func (s *StealthSession) TotalBytes() uint64 { return s.BytesTx() + s.BytesRx() }
func (s *StealthSession) LastRxAt() time.Time {
	var best time.Time
	if ns := s.lastRxNs.Load(); ns != 0 {
		best = time.Unix(0, ns)
	}
	if s.irConn != nil {
		if irRx := s.irConn.LastRxAt(); irRx.After(best) {
			best = irRx
		}
	}
	if q, ok := s.pktConn.(FlowLastRxQuerier); ok && s.remoteAP.IsValid() {
		if wireRx := q.FlowLastRxAt(s.remoteAP); wireRx.After(best) {
			best = wireRx
		}
	}
	return best
}
func (s *StealthSession) IsDraining() bool        { return s.draining.Load() }

// IsClosed reports whether the session or its underlying transport engine is closed.
func (s *StealthSession) IsClosed() bool {
	if s.closed.Load() {
		return true
	}
	if s.irConn != nil {
		return s.irConn.IsClosed()
	}
	return s.smuxSess == nil || s.smuxSess.IsClosed()
}

// SetDraining marks the session draining so no new streams are opened on it.
// If no active streams remain, it invokes the onDrained callback immediately.
func (s *StealthSession) SetDraining(draining bool) {
	s.draining.Store(draining)
	if draining && s.activeStreams.Load() == 0 {
		s.notifyDrained()
	}
}

// RTTMs returns the smoothed RTT in milliseconds.
func (s *StealthSession) RTTMs() int64 {
	if s.irConn != nil {
		return int64(math.Round(s.irConn.Stats().SRTTMs))
	}
	if s.kcpSess == nil {
		return 0
	}
	srtt := s.kcpSess.GetSRTT()
	if srtt < 0 {
		return 0
	}
	return int64(srtt)
}

// Stats returns a point-in-time SessionStats snapshot including v2 irproto telemetry.
func (s *StealthSession) Stats() SessionStats {
	age := s.clock.Now().Sub(s.createdAt).Seconds()
	if age < 0 {
		age = 0
	}
	st := SessionStats{
		ID:            s.id,
		Engine:        s.engine,
		Family:        s.family,
		StealthMode:   s.stealthMode,
		LocalAddr:     s.localAddr,
		RemoteAddr:    s.remoteAddr,
		CreatedAt:     s.createdAt,
		AgeSec:        age,
		Draining:      s.draining.Load(),
		ActiveStreams: int(s.activeStreams.Load()),
		ActiveMTU:     s.ActiveMTU(),
		BytesTx:       s.BytesTx(),
		BytesRx:       s.BytesRx(),
		RTTMs:         s.RTTMs(),
	}
	if s.irConn != nil {
		cs := s.irConn.Stats()
		st.BtlBwMbps = cs.BtlBwMbps
		st.SRTTMs = cs.SRTTMs
		st.LossRate = cs.LossRate
		st.FECRatio = cs.FECRatio
		st.RetransmitRate = cs.RetransmitRate
		st.ActivePaths = cs.ActivePaths
		if st.ActiveMTU == 0 && cs.MaxPacketSize > 0 {
			st.ActiveMTU = cs.MaxPacketSize
		}
		if len(cs.PathStats) > 0 {
			st.PathStats = make([]PathStats, 0, len(cs.PathStats))
			for _, ps := range cs.PathStats {
				st.PathStats = append(st.PathStats, PathStats{
					SessionID: s.id,
					PathID:    ps.PathID,
					Family:    ps.Family,
					SRTTMs:    ps.SRTTMs,
					LossRate:  ps.LossRate,
					BtlBwMbps: ps.BtlBwMbps,
					TxPackets: ps.TxPackets,
					Degraded:  ps.Degraded,
				})
			}
		}
	} else {
		st.SRTTMs = float64(st.RTTMs)
		st.ActivePaths = 1
	}
	return st
}

func (s *StealthSession) trackStreamOpen() {
	s.activeStreams.Add(1)
	s.onMu.RLock()
	fn := s.onStreamDelta
	s.onMu.RUnlock()
	if fn != nil {
		fn(+1)
	}
}

func (s *StealthSession) trackStreamClose() {
	rem := s.activeStreams.Add(-1)
	s.onMu.RLock()
	deltaFn := s.onStreamDelta
	drainFn := s.onDrained
	s.onMu.RUnlock()
	if deltaFn != nil {
		deltaFn(-1)
	}
	if rem <= 0 && s.draining.Load() && drainFn != nil {
		drainFn(s)
	}
}

func (s *StealthSession) notifyDrained() {
	s.onMu.RLock()
	fn := s.onDrained
	s.onMu.RUnlock()
	if fn != nil {
		fn(s)
	}
}

// OpenStream opens a new smux stream with the internal/protocol header for
// proto ("tcp" or "udp") targeting target ("host:port").
// TCP streams are wrapped in halfCloseStream supporting CloseWrite() error.
func (s *StealthSession) OpenStream(ctx context.Context, proto, target string) (net.Conn, error) {
	if s.IsClosed() {
		return nil, ErrSessionClosed
	}
	if s.IsDraining() {
		return nil, ErrSessionDrain
	}

	var ptype protocol.PType
	switch proto {
	case irconfig.ProtoTCP:
		ptype = protocol.PTCP
	case irconfig.ProtoUDP:
		ptype = protocol.PUDP
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidProto, proto)
	}

	addr, err := tnet.NewAddr(target)
	if err != nil {
		return nil, fmt.Errorf("pool: parse target %q: %w", target, err)
	}

	stream, err := s.openRawStreamWithCtx(ctx)
	if err != nil {
		return nil, err
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetWriteDeadline(dl)
	}
	hdr := protocol.Proto{Type: ptype, Addr: addr}
	if err := hdr.Write(stream); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("pool: write protocol header: %w", err)
	}
	_ = stream.SetWriteDeadline(time.Time{})

	s.trackStreamOpen()
	onClose := func() {
		s.trackStreamClose()
	}

	if proto == irconfig.ProtoTCP {
		if s.irConn != nil {
			// v2 irproto.Stream supports native CloseWrite() half-close with 0 framing overhead.
			return newTrackedStream(stream, onClose), nil
		}
		return newHalfCloseStream(stream, onClose), nil
	}
	return newTrackedStream(stream, onClose), nil
}

// OpenDatagramFlow registers a compact 4-byte flowID over a control smux stream
// and returns a zero-HoL unreliable UDP datagram bypass connection (with automatic
// reliable stream fallback for oversized datagrams).
func (s *StealthSession) OpenDatagramFlow(ctx context.Context, target string) (bridge.DatagramConn, error) {
	if !s.allowDatagram {
		return nil, bridge.ErrDatagramUnsupported
	}
	if s.IsClosed() {
		return nil, ErrSessionClosed
	}
	if s.IsDraining() {
		return nil, ErrSessionDrain
	}
	dp, ok := s.pktConn.(DatagramPacketConn)
	if !ok {
		return nil, bridge.ErrDatagramUnsupported
	}

	addr, err := tnet.NewAddr(target)
	if err != nil {
		return nil, fmt.Errorf("pool: parse datagram target %q: %w", target, err)
	}

	flowID := s.nextFlowID.Add(1)
	if flowID == 0 {
		flowID = s.nextFlowID.Add(1)
	}

	stream, err := s.openRawStreamWithCtx(ctx)
	if err != nil {
		return nil, err
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	} else {
		_ = stream.SetDeadline(time.Now().Add(defaultStreamOpenTimeout))
	}

	hdr := protocol.Proto{Type: protocol.PUDPDatagram, Addr: addr, FlowID: flowID}
	if err := hdr.Write(stream); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("pool: write PUDPDatagram header: %w", err)
	}

	var resp protocol.Proto
	if err := resp.Read(stream); err != nil {
		_ = stream.Close()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			// Peer either does not support PUDPDatagram (v1.2) or rejected the target.
			// Fallback to PUDP stream lets v1.2 work while Kharej still enforces IsTargetAllowed.
			return nil, bridge.ErrDatagramUnsupported
		}
		return nil, fmt.Errorf("pool: read PUDPDatagramOK: %w", err)
	}
	if resp.Type != protocol.PUDPDatagramOK {
		_ = stream.Close()
		return nil, bridge.ErrDatagramUnsupported
	}
	_ = stream.SetDeadline(time.Time{})

	s.trackStreamOpen()
	flow := &clientDatagramFlow{
		sess:      s,
		dp:        dp,
		flowID:    flowID,
		ctrl:      stream,
		rxCh:      make(chan []byte, datagramFlowRxQueueLen),
		done:      make(chan struct{}),
		onClose:   func() { s.trackStreamClose() },
	}

	s.dgramMu.Lock()
	if s.closed.Load() {
		s.dgramMu.Unlock()
		_ = stream.Close()
		s.trackStreamClose()
		return nil, ErrSessionClosed
	}
	s.dgramFlows[flowID] = flow
	s.dgramMu.Unlock()

	// Read oversize fallback datagrams and peer teardown notifications from the control stream.
	go flow.readControlLoop()
	return flow, nil
}

func (s *StealthSession) handleIncomingDatagram(_ netip.AddrPort, payload []byte) {
	if len(payload) < DatagramEnvelopeHeaderLen {
		return
	}
	flowID := binary.BigEndian.Uint32(payload[0:4])
	data := payload[4:]
	s.bytesRx.Add(uint64(len(data)))
	if s.clock != nil {
		s.lastRxNs.Store(s.clock.Now().UnixNano())
	}

	s.dgramMu.RLock()
	flow := s.dgramFlows[flowID]
	s.dgramMu.RUnlock()
	if flow == nil {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	flow.deliver(cp)
}

type clientDatagramFlow struct {
	sess    *StealthSession
	dp      DatagramPacketConn
	flowID  uint32
	ctrl    net.Conn
	ctrlMu  sync.Mutex
	rxCh    chan []byte
	done    chan struct{}
	once    sync.Once
	onClose func()
}

func (f *clientDatagramFlow) MaxDatagramPayload() int {
	return f.sess.MaxDatagramPayload()
}

func (f *clientDatagramFlow) SendDatagram(payload []byte) error {
	select {
	case <-f.done:
		return ErrSessionClosed
	default:
	}

	maxP := f.sess.MaxDatagramPayload()
	if maxP > 0 && len(payload) <= maxP {
		total := DatagramEnvelopeHeaderLen + len(payload)
		var stackBuf [2048]byte
		var env []byte
		if total <= len(stackBuf) {
			env = stackBuf[:total]
		} else {
			env = make([]byte, total)
		}
		binary.BigEndian.PutUint32(env[0:4], f.flowID)
		copy(env[4:], payload)
		if _, err := f.dp.WriteDatagramTo(env, f.sess.remoteUDPAddr); err != nil {
			if errors.Is(err, record.ErrPayloadTooLarge) {
				return f.sendStreamFallback(payload)
			}
			return err
		}
		f.sess.bytesTx.Add(uint64(len(payload)))
		return nil
	}
	return f.sendStreamFallback(payload)
}

func (f *clientDatagramFlow) sendStreamFallback(payload []byte) error {
	f.ctrlMu.Lock()
	defer f.ctrlMu.Unlock()
	return bridge.WriteDatagram(f.ctrl, payload)
}

func (f *clientDatagramFlow) deliver(pkt []byte) {
	select {
	case <-f.done:
		return
	default:
	}
	select {
	case f.rxCh <- pkt:
	default:
		// Unreliable datagram drop on backpressure.
	}
}

func (f *clientDatagramFlow) readControlLoop() {
	defer f.Close()
	buf := make([]byte, bridge.MaxDatagramSize)
	for {
		n, err := bridge.ReadDatagram(f.ctrl, buf)
		if err != nil {
			return
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		f.deliver(cp)
	}
}

func (f *clientDatagramFlow) RecvDatagram(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case pkt := <-f.rxCh:
		return pkt, nil
	case <-f.done:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *clientDatagramFlow) Close() error {
	var err error
	f.once.Do(func() {
		close(f.done)
		f.sess.dgramMu.Lock()
		if cur := f.sess.dgramFlows[f.flowID]; cur == f {
			delete(f.sess.dgramFlows, f.flowID)
		}
		f.sess.dgramMu.Unlock()
		err = f.ctrl.Close()
		if f.onClose != nil {
			f.onClose()
		}
	})
	return err
}

// Ping executes a single PPING -> PPONG liveness round-trip over a dedicated smux stream.
func (s *StealthSession) Ping(ctx context.Context) error {
	if s.IsClosed() {
		return ErrSessionClosed
	}
	stream, err := s.openRawStreamWithCtx(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()

	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(5 * time.Second)
	}
	_ = stream.SetDeadline(dl)

	// Cancel blocked stream I/O immediately if ctx is cancelled.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = stream.SetDeadline(time.Now())
		case <-done:
		}
	}()

	req := protocol.Proto{Type: protocol.PPING}
	if err := req.Write(stream); err != nil {
		return fmt.Errorf("pool: write PPING: %w", err)
	}
	var resp protocol.Proto
	if err := resp.Read(stream); err != nil {
		return fmt.Errorf("pool: read PPONG: %w", err)
	}
	if resp.Type != protocol.PPONG {
		return fmt.Errorf("%w: got type 0x%02x", ErrPingMismatch, resp.Type)
	}
	return nil
}

func (s *StealthSession) acceptRawStream() (net.Conn, error) {
	if s.irConn != nil {
		return s.irConn.AcceptStream()
	}
	if s.smuxSess == nil {
		return nil, ErrSessionClosed
	}
	return s.smuxSess.AcceptStream()
}

func (s *StealthSession) openRawStreamWithCtx(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.irConn != nil {
		return s.irConn.OpenStream()
	}
	type res struct {
		st  *smux.Stream
		err error
	}
	ch := make(chan res, 1)
	go func() {
		st, err := s.smuxSess.OpenStream()
		ch <- res{st: st, err: err}
	}()

	select {
	case r := <-ch:
		return r.st, r.err
	case <-ctx.Done():
		// Drain late stream if OpenStream succeeded concurrently with cancellation.
		go func() {
			if r := <-ch; r.st != nil {
				_ = r.st.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// Close gracefully closes the transport engine (irproto or smux+KCP) and (for client sessions)
// the underlying StealthPacketConn (which transmits Shadow TCP FIN+ACK).
func (s *StealthSession) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.dgramMu.Lock()
		flows := make([]*clientDatagramFlow, 0, len(s.dgramFlows))
		for _, f := range s.dgramFlows {
			flows = append(flows, f)
		}
		s.dgramFlows = make(map[uint32]*clientDatagramFlow)
		s.dgramMu.Unlock()
		for _, f := range flows {
			_ = f.Close()
		}
		if s.irConn != nil {
			if err := s.irConn.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.smuxSess != nil {
			if err := s.smuxSess.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) && firstErr == nil {
				firstErr = err
			}
		}
		if s.kcpSess != nil {
			if err := s.kcpSess.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) && firstErr == nil {
				firstErr = err
			}
		}
		if s.ownPkt && s.pktConn != nil {
			if err := s.pktConn.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		s.subflowMu.Lock()
		subs := s.subflows
		s.subflows = nil
		s.subflowMu.Unlock()
		for _, sub := range subs {
			if err := sub.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

// trackedStream wraps a net.Conn (e.g. *irproto.Stream or UDP *smux.Stream) to invoke onClose
// exactly once while forwarding TCP-style CloseWrite() half-close when supported.
type trackedStream struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func newTrackedStream(conn net.Conn, onClose func()) *trackedStream {
	return &trackedStream{Conn: conn, onClose: onClose}
}

func (t *trackedStream) CloseWrite() error {
	if cw, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (t *trackedStream) Close() error {
	var err error
	t.closeOnce.Do(func() {
		err = t.Conn.Close()
		if t.onClose != nil {
			t.onClose()
		}
	})
	return err
}

// halfCloseStream wraps a bidirectional stream (such as *smux.Stream, whose Close()
// tears down both directions immediately) in a lightweight chunked framing protocol:
//
//	[type(1B)][len(2B big-endian)][payload(len B)]
//	  0x01 = DATA (up to 32 KiB per frame)
//	  0x02 = FIN / HALF_CLOSE (len == 0)
//
// Calling CloseWrite() transmits the 3-byte FIN frame without closing the underlying
// stream, allowing trailing response bytes from the peer to arrive intact until the
// peer also sends FIN (or Close() is called).
type halfCloseStream struct {
	conn net.Conn

	readMu  sync.Mutex
	hdrBuf  [hcHeaderLen]byte
	hdrOff  int
	remLen  int

	writeMu  sync.Mutex
	writeBuf []byte

	// Atomic bitmask:
	//   bit 0 (1): localWriteClosed
	//   bit 1 (2): peerReadEOF
	//   bit 2 (4): closed
	state     atomic.Uint32
	closeOnce sync.Once
	onClose   func()
}

const (
	hcBitWriteClosed uint32 = 1 << 0
	hcBitReadEOF     uint32 = 1 << 1
	hcBitClosed      uint32 = 1 << 2
)

// newHalfCloseStream wraps conn in a half-close-capable net.Conn.
func newHalfCloseStream(conn net.Conn, onClose func()) *halfCloseStream {
	return &halfCloseStream{
		conn:    conn,
		onClose: onClose,
	}
}

func (h *halfCloseStream) markStateBit(bit uint32) {
	for {
		old := h.state.Load()
		next := old | bit
		if h.state.CompareAndSwap(old, next) {
			if (next & (hcBitWriteClosed | hcBitReadEOF)) == (hcBitWriteClosed | hcBitReadEOF) {
				_ = h.closeUnderlying()
			}
			return
		}
	}
}

func (h *halfCloseStream) closeUnderlying() error {
	var err error
	h.closeOnce.Do(func() {
		for {
			old := h.state.Load()
			if h.state.CompareAndSwap(old, old|hcBitClosed|hcBitWriteClosed|hcBitReadEOF) {
				break
			}
		}
		err = h.conn.Close()
		if h.onClose != nil {
			h.onClose()
		}
	})
	return err
}

// Read decodes DATA frames and returns io.EOF upon receiving the peer's FIN frame
// (or underlying stream EOF). Partial header or body reads across read deadlines are
// fully resumable without losing frame alignment.
func (h *halfCloseStream) Read(p []byte) (int, error) {
	h.readMu.Lock()
	defer h.readMu.Unlock()

	if h.state.Load()&hcBitReadEOF != 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	for h.remLen == 0 {
		for h.hdrOff < hcHeaderLen {
			n, err := h.conn.Read(h.hdrBuf[h.hdrOff:])
			h.hdrOff += n
			if err != nil {
				if errors.Is(err, io.EOF) {
					h.markStateBit(hcBitReadEOF)
					return 0, io.EOF
				}
				return 0, err
			}
		}
		h.hdrOff = 0
		ftype := h.hdrBuf[0]
		flen := int(binary.BigEndian.Uint16(h.hdrBuf[1:3]))

		switch ftype {
		case hcFrameFIN:
			if flen != 0 {
				return 0, fmt.Errorf("%w: FIN frame with non-zero length %d", ErrInvalidFrame, flen)
			}
			h.markStateBit(hcBitReadEOF)
			return 0, io.EOF
		case hcFrameData:
			if flen > maxHalfCloseChunk {
				return 0, fmt.Errorf("%w: DATA frame length %d exceeds max %d", ErrInvalidFrame, flen, maxHalfCloseChunk)
			}
			if flen == 0 {
				continue
			}
			h.remLen = flen
		default:
			return 0, fmt.Errorf("%w: unknown frame type 0x%02x", ErrInvalidFrame, ftype)
		}
	}

	toRead := len(p)
	if toRead > h.remLen {
		toRead = h.remLen
	}
	n, err := h.conn.Read(p[:toRead])
	h.remLen -= n
	if err != nil {
		if errors.Is(err, io.EOF) {
			h.markStateBit(hcBitReadEOF)
			if n > 0 {
				return n, nil
			}
			return 0, io.EOF
		}
		return n, err
	}
	return n, nil
}

// Write frames p into one or more DATA chunks (<= 32 KiB each) and writes them
// atomically under writeMu so concurrent Write/CloseWrite never interleave frames.
func (h *halfCloseStream) Write(p []byte) (int, error) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()

	if h.state.Load()&(hcBitWriteClosed|hcBitClosed) != 0 {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	for written < len(p) {
		chunk := p[written:]
		if len(chunk) > maxHalfCloseChunk {
			chunk = chunk[:maxHalfCloseChunk]
		}
		need := hcHeaderLen + len(chunk)
		if cap(h.writeBuf) < need {
			h.writeBuf = make([]byte, need)
		}
		frame := h.writeBuf[:need]
		frame[0] = hcFrameData
		binary.BigEndian.PutUint16(frame[1:3], uint16(len(chunk)))
		copy(frame[hcHeaderLen:], chunk)

		if err := writeFull(h.conn, frame); err != nil {
			return written, err
		}
		written += len(chunk)
	}
	return written, nil
}

// CloseWrite transmits the 3-byte FIN frame to signal write-side EOF to the peer
// while leaving the read direction open for trailing response bytes.
func (h *halfCloseStream) CloseWrite() error {
	h.writeMu.Lock()
	if h.state.Load()&(hcBitWriteClosed|hcBitClosed) != 0 {
		h.writeMu.Unlock()
		return nil
	}
	fin := [hcHeaderLen]byte{hcFrameFIN, 0x00, 0x00}
	err := writeFull(h.conn, fin[:])
	h.writeMu.Unlock()

	h.markStateBit(hcBitWriteClosed)
	return err
}

// Close tears down both directions and closes the underlying stream once.
func (h *halfCloseStream) Close() error {
	return h.closeUnderlying()
}

func (h *halfCloseStream) LocalAddr() net.Addr                { return h.conn.LocalAddr() }
func (h *halfCloseStream) RemoteAddr() net.Addr               { return h.conn.RemoteAddr() }
func (h *halfCloseStream) SetDeadline(t time.Time) error      { return h.conn.SetDeadline(t) }
func (h *halfCloseStream) SetReadDeadline(t time.Time) error  { return h.conn.SetReadDeadline(t) }
func (h *halfCloseStream) SetWriteDeadline(t time.Time) error { return h.conn.SetWriteDeadline(t) }

func writeFull(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}
