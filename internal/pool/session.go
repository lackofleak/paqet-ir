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

	"paqet/internal/irconfig"
	"paqet/internal/protocol"
	"paqet/internal/stealth/record"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/tnet"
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

// FlowStealthModeQuerier is optionally implemented by server StealthPacketConn
// to report the per-flow stealth wire mode ("tls13_real" or "stateless_psk").
type FlowStealthModeQuerier interface {
	FlowStealthMode(remote netip.AddrPort) string
}

// SessionStats is a point-in-time snapshot of one KCP+smux stealth session.
type SessionStats struct {
	ID            string
	Family        string
	StealthMode   string
	LocalAddr     string
	RemoteAddr    string
	CreatedAt     time.Time
	AgeSec        float64
	Draining      bool
	ActiveStreams int
	BytesTx       uint64
	BytesRx       uint64
	RTTMs         int64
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
// across the KCP<->smux boundary with zero extra allocations and track last RX time.
type countingRWC struct {
	rwc      io.ReadWriteCloser
	tx       *atomic.Uint64
	rx       *atomic.Uint64
	lastRxNs *atomic.Int64
	clock    Clock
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

// StealthSession wraps a Phase 2 StealthPacketConn under kcp-go (BlockCrypt=nil)
// and smux v2, tracking live metrics, draining state, and half-close streams.
type StealthSession struct {
	id          string
	family      string
	stealthMode string
	localAddr   string
	remoteAddr  string
	remoteAP    netip.AddrPort
	kcpMTU      int

	pktConn   net.PacketConn
	kcpSess   *kcp.UDPSession
	smuxSess  *smux.Session
	ownPkt    bool
	createdAt time.Time
	clock     Clock

	bytesTx       atomic.Uint64
	bytesRx       atomic.Uint64
	lastRxNs      atomic.Int64
	activeStreams atomic.Int64
	draining      atomic.Bool
	closed        atomic.Bool
	closeOnce     sync.Once

	onMu          sync.RWMutex
	onStreamDelta func(delta int64)
	onDrained     func(s *StealthSession)
}

// NewClientSession wraps pktConn (e.g. *wire.StealthPacketConn) in kcp.NewConn
// with BlockCrypt=nil + synced MTU + smux.Client v2.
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
	params, err := opts.Config.Transport.ResolveKCPParams()
	if err != nil {
		return nil, fmt.Errorf("pool: resolve KCP params: %w", err)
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

	// CRITICAL: BlockCrypt MUST be nil (Phase 2 TLS 1.3 AEAD provides encryption).
	kcpSess, err := kcp.NewConn(remAP.String(), nil, params.DataShards, params.ParityShards, pktConn)
	if err != nil {
		return nil, fmt.Errorf("pool: kcp.NewConn: %w", err)
	}

	mtu := ComputeKCPMTU(opts.Config, pktConn, remAP, opts.IfaceMTU)
	ApplyKCPParams(kcpSess, params, mtu)

	stealthMode := irconfig.StealthModeTLS13Real
	if q, ok := pktConn.(StealthModeQuerier); ok {
		if m := q.ActiveStealthMode(); m != "" {
			stealthMode = m
		}
	} else if opts.Config.Stealth.Mode == irconfig.StealthModeStatelessPSK {
		stealthMode = irconfig.StealthModeStatelessPSK
	}

	s := &StealthSession{
		id:            opts.ID,
		family:        family,
		stealthMode:   stealthMode,
		remoteAddr:    remAP.String(),
		remoteAP:      remAP,
		kcpMTU:        mtu,
		pktConn:       pktConn,
		kcpSess:       kcpSess,
		ownPkt:        true,
		createdAt:     clk.Now(),
		clock:         clk,
		onStreamDelta: opts.OnStreamDelta,
		onDrained:     opts.OnDrained,
	}
	if la := pktConn.LocalAddr(); la != nil {
		s.localAddr = la.String()
	}

	smuxCfg := BuildSmuxConfig(opts.Config, params)
	rwc := &countingRWC{rwc: kcpSess, tx: &s.bytesTx, rx: &s.bytesRx, lastRxNs: &s.lastRxNs, clock: clk}
	smuxSess, err := smux.Client(rwc, smuxCfg)
	if err != nil {
		_ = kcpSess.Close()
		return nil, fmt.Errorf("pool: smux.Client: %w", err)
	}
	s.smuxSess = smuxSess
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
		id:          id,
		family:      family,
		stealthMode: stealthMode,
		remoteAP:    remAP,
		kcpMTU:     mtu,
		pktConn:    pktConn,
		kcpSess:    kcpSess,
		ownPkt:     false, // ServerRunner owns the shared listener pktConn
		createdAt:  time.Now(),
		clock:      RealClock{},
	}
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
	rwc := &countingRWC{rwc: kcpSess, tx: &s.bytesTx, rx: &s.bytesRx, lastRxNs: &s.lastRxNs, clock: s.clock}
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
func (s *StealthSession) Family() string          { return s.family }
func (s *StealthSession) StealthMode() string     { return s.stealthMode }
func (s *StealthSession) LocalAddr() string       { return s.localAddr }
func (s *StealthSession) RemoteAddr() string      { return s.remoteAddr }
func (s *StealthSession) RemoteAddrPort() netip.AddrPort { return s.remoteAP }
func (s *StealthSession) KCPMTU() int             { return s.kcpMTU }
func (s *StealthSession) CreatedAt() time.Time    { return s.createdAt }
func (s *StealthSession) ActiveStreams() int64    { return s.activeStreams.Load() }
func (s *StealthSession) BytesTx() uint64         { return s.bytesTx.Load() }
func (s *StealthSession) BytesRx() uint64         { return s.bytesRx.Load() }
func (s *StealthSession) TotalBytes() uint64      { return s.bytesTx.Load() + s.bytesRx.Load() }
func (s *StealthSession) LastRxAt() time.Time {
	var best time.Time
	if ns := s.lastRxNs.Load(); ns != 0 {
		best = time.Unix(0, ns)
	}
	if q, ok := s.pktConn.(FlowLastRxQuerier); ok && s.remoteAP.IsValid() {
		if wireRx := q.FlowLastRxAt(s.remoteAP); wireRx.After(best) {
			best = wireRx
		}
	}
	return best
}
func (s *StealthSession) IsDraining() bool        { return s.draining.Load() }

// IsClosed reports whether the session or its underlying smux session is closed.
func (s *StealthSession) IsClosed() bool {
	if s.closed.Load() {
		return true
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

// RTTMs returns the smoothed KCP RTT in milliseconds.
func (s *StealthSession) RTTMs() int64 {
	if s.kcpSess == nil {
		return 0
	}
	srtt := s.kcpSess.GetSRTT()
	if srtt < 0 {
		return 0
	}
	return int64(srtt)
}

// Stats returns a point-in-time SessionStats snapshot.
func (s *StealthSession) Stats() SessionStats {
	age := s.clock.Now().Sub(s.createdAt).Seconds()
	if age < 0 {
		age = 0
	}
	return SessionStats{
		ID:            s.id,
		Family:        s.family,
		StealthMode:   s.stealthMode,
		LocalAddr:     s.localAddr,
		RemoteAddr:    s.remoteAddr,
		CreatedAt:     s.createdAt,
		AgeSec:        age,
		Draining:      s.draining.Load(),
		ActiveStreams: int(s.activeStreams.Load()),
		BytesTx:       s.bytesTx.Load(),
		BytesRx:       s.bytesRx.Load(),
		RTTMs:         s.RTTMs(),
	}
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
		return newHalfCloseStream(stream, onClose), nil
	}
	return newTrackedStream(stream, onClose), nil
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

func (s *StealthSession) openRawStreamWithCtx(ctx context.Context) (*smux.Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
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

// Close gracefully closes smux, KCP, and (for client sessions) the underlying
// StealthPacketConn (which transmits Shadow TCP FIN+ACK).
func (s *StealthSession) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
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
	})
	return firstErr
}

// trackedStream wraps a net.Conn (e.g. UDP *smux.Stream) to invoke onClose exactly once.
type trackedStream struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func newTrackedStream(conn net.Conn, onClose func()) *trackedStream {
	return &trackedStream{Conn: conn, onClose: onClose}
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
