//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/bridge"
	"paqet/internal/irconfig"
	"paqet/internal/pool"
	"paqet/internal/status"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
	"paqet/internal/stealth/wire"
)

type capturedWireSeg struct {
	payloadLen  int
	startsTLS13 bool
	psh         bool
	seq         uint32
}

type simMPWANLink struct {
	oneWayDelay   time.Duration
	rateBytesPerS float64
	maxQueueBytes int
	lossRateBits  atomic.Uint64
	blackholed    atomic.Bool
	dropSYN       atomic.Bool

	mu          sync.Mutex
	rng         *mrand.Rand
	nextFreeAt  time.Time
	captureOn   bool
	captured    []capturedWireSeg
	txBytes     atomic.Uint64
	droppedLoss atomic.Uint64
	droppedTail atomic.Uint64
	droppedSYN  atomic.Uint64
	rstCount    atomic.Uint64

	pipeCh    chan wanInFlight
	closeCh   chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
	wg        sync.WaitGroup
}

func newSimMPWANLink(oneWay time.Duration, rateMbps float64, maxQueueBytes int, lossRate float64, dropSYN bool, seed int64) *simMPWANLink {
	l := &simMPWANLink{
		oneWayDelay:   oneWay,
		rateBytesPerS: (rateMbps * 1_000_000.0) / 8.0,
		maxQueueBytes: maxQueueBytes,
		rng:           mrand.New(mrand.NewSource(seed)),
		pipeCh:        make(chan wanInFlight, 16384),
		closeCh:       make(chan struct{}),
	}
	l.lossRateBits.Store(math.Float64bits(lossRate))
	l.dropSYN.Store(dropSYN)
	l.wg.Add(1)
	go l.deliverLoop()
	return l
}

func (l *simMPWANLink) setLossRate(r float64) {
	l.lossRateBits.Store(math.Float64bits(r))
}

func (l *simMPWANLink) setBlackhole(on bool) {
	l.blackholed.Store(on)
}

func (l *simMPWANLink) startCapture() {
	l.mu.Lock()
	l.captureOn = true
	l.captured = l.captured[:0]
	l.mu.Unlock()
}

func (l *simMPWANLink) snapshotCapture() []capturedWireSeg {
	l.mu.Lock()
	out := append([]capturedWireSeg(nil), l.captured...)
	l.mu.Unlock()
	return out
}

func (l *simMPWANLink) deliverLoop() {
	defer l.wg.Done()
	for {
		select {
		case <-l.closeCh:
			return
		case item := <-l.pipeCh:
			wait := time.Until(item.deliverAt)
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-timer.C:
				case <-l.closeCh:
					timer.Stop()
					return
				}
			}
			if !l.closed.Load() {
				item.deliver(item.seg)
			}
		}
	}
}

func (l *simMPWANLink) transmit(seg tcpstate.Segment, deliver func(tcpstate.Segment)) {
	if l.closed.Load() {
		return
	}
	if seg.Flags.RST {
		l.rstCount.Add(1)
	}
	if l.dropSYN.Load() && seg.Flags.SYN {
		l.droppedSYN.Add(1)
		return
	}

	wireBytes := len(seg.Payload) + 66
	l.txBytes.Add(uint64(wireBytes))

	isDataSeg := len(seg.Payload) > 0 && !seg.Flags.SYN && !seg.Flags.FIN && !seg.Flags.RST
	startsTLS := len(seg.Payload) >= 5 && seg.Payload[0] == 0x17 && seg.Payload[1] == 0x03 && seg.Payload[2] == 0x03

	l.mu.Lock()
	if l.captureOn && isDataSeg {
		l.captured = append(l.captured, capturedWireSeg{
			payloadLen:  len(seg.Payload),
			startsTLS13: startsTLS,
			psh:         seg.Flags.PSH,
			seq:         seg.Seq,
		})
	}
	if l.blackholed.Load() {
		l.mu.Unlock()
		l.droppedLoss.Add(1)
		return
	}
	lossRate := math.Float64frombits(l.lossRateBits.Load())
	if isDataSeg && lossRate > 0 && l.rng.Float64() < lossRate {
		l.mu.Unlock()
		l.droppedLoss.Add(1)
		return
	}

	now := time.Now()
	if l.nextFreeAt.Before(now) {
		l.nextFreeAt = now
	}
	backlogDur := l.nextFreeAt.Sub(now)
	queued := int(backlogDur.Seconds() * l.rateBytesPerS)
	if isDataSeg && l.maxQueueBytes > 0 && queued+wireBytes > l.maxQueueBytes {
		l.mu.Unlock()
		l.droppedTail.Add(1)
		return
	}

	serDur := time.Duration(float64(wireBytes) / l.rateBytesPerS * float64(time.Second))
	departAt := l.nextFreeAt.Add(serDur)
	l.nextFreeAt = departAt
	deliverAt := departAt.Add(l.oneWayDelay)

	cp := seg.Clone()
	cp.Local, cp.Remote = cp.Remote, cp.Local
	select {
	case l.pipeCh <- wanInFlight{deliverAt: deliverAt, seg: cp, deliver: deliver}:
	default:
		l.droppedTail.Add(1)
	}
	l.mu.Unlock()
}

func (l *simMPWANLink) close() {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.closeCh)
	})
	l.wg.Wait()
}

type simMPPathPair struct {
	c2s *simMPWANLink
	s2c *simMPWANLink
}

// simMultiPathWANHub models independent per-path WAN links (e.g. dual-stack IPv4 + IPv6 or
// multiple rotated IPv6 /64 5-tuples) feeding a single Kharej server RawTransport, and
// implements wire.BatchRawTransport (sendmmsg) with wire-level telemetry.
type simMultiPathWANHub struct {
	srvAddrV4 netip.AddrPort
	srvAddrV6 netip.AddrPort
	paths     []*simMPPathPair

	mu       sync.RWMutex
	clients  map[netip.AddrPort]*simMPClientTr
	srvTr    *simMPServerTr
	nextPort uint32
}

type simMPPathSpec struct {
	rtt        time.Duration
	rateMbps   float64
	queueBytes int
	lossRate   float64
	dropSYN    bool
}

func newSimMultiPathWANHub(srvV4, srvV6 netip.AddrPort, specs []simMPPathSpec) *simMultiPathWANHub {
	h := &simMultiPathWANHub{
		srvAddrV4: srvV4,
		srvAddrV6: srvV6,
		paths:     make([]*simMPPathPair, len(specs)),
		clients:   make(map[netip.AddrPort]*simMPClientTr),
		nextPort:  48000,
	}
	for i, sp := range specs {
		h.paths[i] = &simMPPathPair{
			c2s: newSimMPWANLink(sp.rtt/2, sp.rateMbps, sp.queueBytes, sp.lossRate, sp.dropSYN, int64(3001+i*100)),
			s2c: newSimMPWANLink(sp.rtt/2, sp.rateMbps, sp.queueBytes, sp.lossRate, sp.dropSYN, int64(4001+i*100)),
		}
	}
	localSrv := srvV4
	if !localSrv.IsValid() {
		localSrv = srvV6
	}
	h.srvTr = &simMPServerTr{
		hub:     h,
		local:   localSrv,
		rxCh:    make(chan tcpstate.Segment, 16384),
		closeCh: make(chan struct{}),
	}
	return h
}

func (h *simMultiPathWANHub) totalRSTs() uint64 {
	var total uint64
	for _, p := range h.paths {
		total += p.c2s.rstCount.Load() + p.s2c.rstCount.Load()
	}
	return total
}

func (h *simMultiPathWANHub) close() {
	for _, p := range h.paths {
		p.c2s.close()
		p.s2c.close()
	}
	_ = h.srvTr.Close()
}

func (h *simMultiPathWANHub) newClientOnPath(ip netip.Addr, pathIdx int) *simMPClientTr {
	port := uint16(atomic.AddUint32(&h.nextPort, 1))
	ap := netip.AddrPortFrom(ip.Unmap(), port)
	c := &simMPClientTr{
		hub:     h,
		pathIdx: pathIdx,
		local:   ap,
		rxCh:    make(chan tcpstate.Segment, 16384),
		closeCh: make(chan struct{}),
	}
	h.mu.Lock()
	h.clients[ap] = c
	h.mu.Unlock()
	return c
}

type simMPClientTr struct {
	hub            *simMultiPathWANHub
	pathIdx        int
	local          netip.AddrPort
	rxCh           chan tcpstate.Segment
	closeCh        chan struct{}
	closeOnce      sync.Once
	closed         atomic.Bool
	sendCalls      atomic.Uint64
	batchSendCalls atomic.Uint64
	batchSegs      atomic.Uint64
}

var _ wire.BatchRawTransport = (*simMPClientTr)(nil)

func (c *simMPClientTr) Send(seg tcpstate.Segment) error {
	if c.closed.Load() {
		return tcpstate.ErrClosed
	}
	c.sendCalls.Add(1)
	c.hub.paths[c.pathIdx].c2s.transmit(seg, func(s tcpstate.Segment) {
		select {
		case c.hub.srvTr.rxCh <- s:
		default:
		}
	})
	return nil
}

func (c *simMPClientTr) SendBatch(segs []tcpstate.Segment) error {
	if c.closed.Load() {
		return tcpstate.ErrClosed
	}
	c.batchSendCalls.Add(1)
	c.batchSegs.Add(uint64(len(segs)))
	link := c.hub.paths[c.pathIdx].c2s
	for _, seg := range segs {
		link.transmit(seg, func(s tcpstate.Segment) {
			select {
			case c.hub.srvTr.rxCh <- s:
			default:
			}
		})
	}
	return nil
}

func (c *simMPClientTr) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-c.rxCh:
		return seg, nil
	case <-c.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (c *simMPClientTr) LocalAddr() netip.AddrPort { return c.local }
func (c *simMPClientTr) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}

type simMPServerTr struct {
	hub            *simMultiPathWANHub
	local          netip.AddrPort
	rxCh           chan tcpstate.Segment
	closeCh        chan struct{}
	closeOnce      sync.Once
	closed         atomic.Bool
	batchSendCalls atomic.Uint64
	batchSegs      atomic.Uint64
}

var _ wire.BatchRawTransport = (*simMPServerTr)(nil)

func (s *simMPServerTr) Send(seg tcpstate.Segment) error {
	if s.closed.Load() {
		return tcpstate.ErrClosed
	}
	s.hub.mu.RLock()
	cli := s.hub.clients[seg.Remote]
	s.hub.mu.RUnlock()
	if cli == nil {
		return nil
	}
	s.hub.paths[cli.pathIdx].s2c.transmit(seg, func(d tcpstate.Segment) {
		select {
		case cli.rxCh <- d:
		default:
		}
	})
	return nil
}

func (s *simMPServerTr) SendBatch(segs []tcpstate.Segment) error {
	if s.closed.Load() {
		return tcpstate.ErrClosed
	}
	s.batchSendCalls.Add(1)
	s.batchSegs.Add(uint64(len(segs)))
	for _, seg := range segs {
		if err := s.Send(seg); err != nil {
			return err
		}
	}
	return nil
}

func (s *simMPServerTr) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-s.rxCh:
		return seg, nil
	case <-s.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (s *simMPServerTr) LocalAddr() netip.AddrPort { return s.local }
func (s *simMPServerTr) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closeCh)
	})
	return nil
}

func newPhase3Env(
	t *testing.T,
	specs []simMPPathSpec,
	stealthMode string,
	profile string,
	mpCfg irconfig.MultipathConfig,
	recordCoalesce string,
	controlPadMax int,
) (
	hub *simMultiPathWANHub,
	pm *pool.PoolManager,
	br *bridge.Bridge,
	srvRunner *pool.ServerRunner,
	statusSrv *status.Server,
	getClientTrs func() []*simMPClientTr,
	cleanup func(),
) {
	t.Helper()

	cert, rootPool := generateE2ETestCert(t, "phase3-mp.example.com")
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	// TCP bulk sink backend.
	tcpSinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp sink: %v", err)
	}
	go func() {
		for {
			conn, err := tcpSinkLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				n, _ := io.Copy(io.Discard, c)
				var resp [8]byte
				binary.BigEndian.PutUint64(resp[:], uint64(n))
				_, _ = c.Write(resp[:])
			}(conn)
		}
	}()

	// TCP interactive 64B ping echo backend.
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tcpSinkLn.Close()
		t.Fatalf("listen tcp echo: %v", err)
	}
	go func() {
		for {
			conn, err := tcpEchoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	srvV4 := netip.MustParseAddrPort("203.0.113.95:443")
	srvV6 := netip.MustParseAddrPort("[2001:db8:95::1]:443")
	hub = newSimMultiPathWANHub(srvV4, srvV6, specs)

	netMode := irconfig.ModeDual
	if len(specs) == 1 {
		netMode = irconfig.ModeIPv4
	}

	buildCfg := func(role string) *irconfig.Config {
		cfg := &irconfig.Config{
			Role:     role,
			Instance: "p3-test",
			Network: irconfig.NetworkConfig{
				Mode:       netMode,
				PreferIPv6: irconfig.BoolPtr(false),
				PeerIPv4:   "203.0.113.95",
				PeerIPv6:   "2001:db8:95::1",
				TunnelPort: 443,
				MTUIPv4:    irconfig.DefaultMTUIPv4,
				MTUIPv6:    irconfig.DefaultMTUIPv6,
				Multipath:  mpCfg,
			},
			Stealth: irconfig.StealthConfig{
				Mode:                stealthMode,
				Cipher:              irconfig.CipherAES128GCM,
				SNI:                 "phase3-mp.example.com",
				UTLSFingerprint:     "chrome",
				PSK:                 pskHex,
				InitialPadPackets:   irconfig.IntPtr(0),
				RecordCoalesce:      recordCoalesce,
				CoalesceMaxSegments: 3,
				ControlPadMaxBytes:  irconfig.IntPtr(controlPadMax),
			},
			Pool: irconfig.PoolConfig{Sessions: 1},
			Transport: irconfig.TransportConfig{
				Engine:         irconfig.EngineV2,
				Profile:        profile,
				PacingEnabled:  irconfig.BoolPtr(true),
				MaxRateMbps:    95.0,
				UDPMode:        irconfig.UDPModeDatagram,
				PLPMTUDEnabled: irconfig.BoolPtr(false),
			},
			AllowedTargets: []string{tcpSinkLn.Addr().String(), tcpEchoLn.Addr().String()},
		}
		if netMode == irconfig.ModeIPv4 {
			cfg.Network.PeerIPv6 = ""
		}
		if role == irconfig.RoleIran {
			cfg.Forwards = []irconfig.ForwardConfig{
				{Name: "tcp-bulk", Protocol: irconfig.ProtoTCP, Listen: "127.0.0.1:0", Target: tcpSinkLn.Addr().String()},
				{Name: "tcp-ping", Protocol: irconfig.ProtoTCP, Listen: "127.0.0.1:0", Target: tcpEchoLn.Addr().String()},
			}
		}
		cfg.ApplyDefaults()
		return cfg
	}

	kharejCfg := buildCfg(irconfig.RoleKharej)
	iranCfg := buildCfg(irconfig.RoleIran)
	kcpParams, err := iranCfg.Transport.ResolveKCPParams()
	if err != nil {
		t.Fatalf("ResolveKCPParams: %v", err)
	}

	srvPkt, err := wire.NewServerStealthPacketConn(hub.srvTr, wire.ServerConnOptions{
		IfaceMTU:            1500,
		BaseMTUIPv4:         kharejCfg.Network.MTUIPv4,
		BaseMTUIPv6:         kharejCfg.Network.MTUIPv6,
		StealthMode:         kharejCfg.Stealth.Mode,
		Profile:             kharejCfg.Transport.Profile,
		RecordCoalesce:      kharejCfg.Stealth.EffectiveRecordCoalesce(),
		CoalesceMaxSegments: kharejCfg.Stealth.EffectiveCoalesceMaxSegments(),
		ControlPadMaxBytes:  kharejCfg.Stealth.EffectiveControlPadMaxBytes(),
		TLS: tls13.ServerOptions{
			PSK:            psk,
			Cipher:         kharejCfg.Stealth.EffectiveCipher(),
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
		},
		Pacing:  pool.BuildPacerOptions(kharejCfg, kcpParams),
		PLPMTUD: pool.BuildPLPMTUDOptions(kharejCfg),
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}

	srvRunner, err = pool.NewServerRunner(kharejCfg, srvPkt, pool.ServerOptions{IfaceMTU: 1500})
	if err != nil {
		t.Fatalf("NewServerRunner: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := srvRunner.Start(ctx); err != nil {
		cancel()
		t.Fatalf("srvRunner.Start: %v", err)
	}

	var trMu sync.Mutex
	var clientTrs []*simMPClientTr

	dialPC := func(dCtx context.Context, req pool.DialRequest, pathIdx int) (net.PacketConn, error) {
		localIP := netip.MustParseAddr("198.51.100.95")
		if req.Family == pool.FamilyIPv6 {
			localIP = netip.MustParseAddr("2001:db8:100::95")
			if req.LocalIP.IsValid() {
				localIP = req.LocalIP
			}
		}
		newTr := func() (wire.RawTransport, error) {
			tr := hub.newClientOnPath(localIP, pathIdx)
			trMu.Lock()
			clientTrs = append(clientTrs, tr)
			trMu.Unlock()
			return tr, nil
		}
		return wire.DialAutoStealthPacketConn(dCtx, newTr, wire.ClientConnOptions{
			RemoteAddr:              req.RemoteAddr,
			IfaceMTU:                1500,
			BaseMTUIPv4:             iranCfg.Network.MTUIPv4,
			BaseMTUIPv6:             iranCfg.Network.MTUIPv6,
			StealthMode:             req.StealthMode,
			Profile:                 iranCfg.Transport.Profile,
			AutoTLSHandshakeTimeout: 600 * time.Millisecond,
			StatelessRetryInterval:  60 * time.Millisecond,
			RecordCoalesce:          iranCfg.Stealth.EffectiveRecordCoalesce(),
			CoalesceMaxSegments:     iranCfg.Stealth.EffectiveCoalesceMaxSegments(),
			ControlPadMaxBytes:      iranCfg.Stealth.EffectiveControlPadMaxBytes(),
			TLS: tls13.ClientOptions{
				SNI:         iranCfg.Stealth.SNI,
				Fingerprint: iranCfg.Stealth.UTLSFingerprint,
				Cipher:      iranCfg.Stealth.EffectiveCipher(),
				PSK:         psk,
				RootCAs:     rootPool,
			},
			Pacing:  pool.BuildPacerOptions(iranCfg, kcpParams),
			PLPMTUD: pool.BuildPLPMTUDOptions(iranCfg),
		})
	}

	dialer := &phase3TestDialer{
		iranCfg: iranCfg,
		dialPC:  dialPC,
		numPath: len(specs),
	}

	pm, err = pool.NewPoolManager(iranCfg, pool.PoolManagerOptions{Dialer: dialer})
	if err != nil {
		cancel()
		t.Fatalf("NewPoolManager: %v", err)
	}
	if err := pm.Start(ctx); err != nil {
		cancel()
		t.Fatalf("pm.Start: %v", err)
	}

	br, err = bridge.New(iranCfg.Forwards, pm, bridge.Options{})
	if err != nil {
		cancel()
		t.Fatalf("bridge.New: %v", err)
	}
	if err := br.Start(ctx); err != nil {
		cancel()
		t.Fatalf("br.Start: %v", err)
	}

	provider := buildSnapshotProvider(iranCfg, nil, func() *pool.PoolStats {
		st := pm.Stats()
		return &st
	}, nil, nil)
	statusSrv, err = status.NewServer("127.0.0.1:0", provider)
	if err != nil {
		cancel()
		t.Fatalf("status.NewServer: %v", err)
	}
	if err := statusSrv.Start(); err != nil {
		cancel()
		t.Fatalf("statusSrv.Start: %v", err)
	}

	getClientTrs = func() []*simMPClientTr {
		trMu.Lock()
		defer trMu.Unlock()
		return append([]*simMPClientTr(nil), clientTrs...)
	}

	cleanup = func() {
		cancel()
		_ = statusSrv.Shutdown(context.Background())
		_ = br.Close()
		_ = pm.Close()
		_ = srvRunner.Close()
		hub.close()
		_ = tcpSinkLn.Close()
		_ = tcpEchoLn.Close()
	}
	return hub, pm, br, srvRunner, statusSrv, getClientTrs, cleanup
}

type phase3TestDialer struct {
	iranCfg *irconfig.Config
	dialPC  func(ctx context.Context, req pool.DialRequest, pathIdx int) (net.PacketConn, error)
	numPath int
	subIdx  atomic.Int32
}

func (d *phase3TestDialer) DialSession(ctx context.Context, req pool.DialRequest) (*pool.StealthSession, error) {
	pc, err := d.dialPC(ctx, req, 0)
	if err != nil {
		return nil, err
	}
	sess, err := pool.NewClientSession(pc, pool.ClientSessionOptions{
		ID:         req.SessionID,
		Family:     req.Family,
		RemoteAddr: req.RemoteAddr,
		IfaceMTU:   1500,
		Config:     d.iranCfg,
	})
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	return sess, nil
}

func (d *phase3TestDialer) DialSubflow(ctx context.Context, req pool.DialRequest) (net.PacketConn, error) {
	idx := int(d.subIdx.Add(1))
	if idx >= d.numPath {
		idx = d.numPath - 1
	}
	return d.dialPC(ctx, req, idx)
}

func transferBulkTCP(t *testing.T, addr string, totalBytes int, onMid func()) (time.Duration, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	t0 := time.Now()
	chunk := bytes.Repeat([]byte{0x5A}, 32*1024)
	rem := totalBytes
	midFired := false
	for rem > 0 {
		n := len(chunk)
		if rem < n {
			n = rem
		}
		if _, err := conn.Write(chunk[:n]); err != nil {
			return time.Since(t0), err
		}
		rem -= n
		if onMid != nil && !midFired && totalBytes-rem >= totalBytes/3 {
			midFired = true
			onMid()
		}
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var ack [8]byte
	_ = conn.SetReadDeadline(time.Now().Add(35 * time.Second))
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return time.Since(t0), err
	}
	dur := time.Since(t0)
	if got := binary.BigEndian.Uint64(ack[:]); got != uint64(totalBytes) {
		t.Fatalf("bulk sink received %d bytes, want %d", got, totalBytes)
	}
	return dur, nil
}

func warmupPing(t *testing.T, addr string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatalf("warmup dial: %v", err)
	}
	defer c.Close()
	var buf [64]byte
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(buf[:]); err != nil {
		t.Fatalf("warmup write: %v", err)
	}
	if _, err := io.ReadFull(c, buf[:]); err != nil {
		t.Fatalf("warmup read: %v", err)
	}
}

func waitForActivePaths(t *testing.T, pm *pool.PoolManager, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pm.Stats().ActivePaths >= want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d active paths (got %d)", want, pm.Stats().ActivePaths)
}

// TestPhase3_PerFlowShapingBypass proves Active-Active Multi-Path striping across 2 paths
// each capped to 30 Mbps (90ms RTT, 3% loss) breaks the per-flow shaping ceiling on a single
// TCP stream (>= 48 Mbps, >= 1.6x single-flow cap) with Wire Overhead <= 1.25x.
func TestPhase3_PerFlowShapingBypass(t *testing.T) {
	bulkBytes := 16 * 1024 * 1024
	minGoodputMbps := 48.0
	if isRaceBuild {
		bulkBytes = 4 * 1024 * 1024
		minGoodputMbps = 24.0
	}

	// 1. Single-path 30 Mbps cap baseline.
	_, pm1, br1, _, _, _, clean1 := newPhase3Env(
		t,
		[]simMPPathSpec{{rtt: 90 * time.Millisecond, rateMbps: 30.0, queueBytes: 128 * 1024, lossRate: 0.03}},
		irconfig.StealthModeTLS13Real,
		irconfig.ProfileBalanced,
		irconfig.MultipathConfig{Enabled: false, Mode: irconfig.MultipathModeOff},
		irconfig.RecordCoalesceAuto,
		64,
	)
	warmupPing(t, br1.BoundAddrs()["tcp-ping"])
	dur1, err := transferBulkTCP(t, br1.BoundAddrs()["tcp-bulk"], bulkBytes/2, nil)
	if err != nil {
		clean1()
		t.Fatalf("single-path baseline failed: %v", err)
	}
	ps1 := pm1.Stats()
	singleMbps := (float64(bulkBytes/2) * 8.0) / (dur1.Seconds() * 1_000_000.0)
	clean1()

	// 2. 2-Path Active-Active Striping (2 x 30 Mbps shaped paths, 90ms RTT, 3% loss).
	hub2, pm2, br2, _, statusSrv, _, clean2 := newPhase3Env(
		t,
		[]simMPPathSpec{
			{rtt: 90 * time.Millisecond, rateMbps: 30.0, queueBytes: 128 * 1024, lossRate: 0.03},
			{rtt: 90 * time.Millisecond, rateMbps: 30.0, queueBytes: 128 * 1024, lossRate: 0.03},
		},
		irconfig.StealthModeTLS13Real,
		irconfig.ProfileBalanced,
		irconfig.MultipathConfig{Enabled: true, Mode: irconfig.MultipathModeStripe, BondDualStack: true},
		irconfig.RecordCoalesceAuto,
		64,
	)
	defer clean2()

	hub2.paths[0].c2s.startCapture()
	hub2.paths[1].c2s.startCapture()
	warmupPing(t, br2.BoundAddrs()["tcp-ping"])
	waitForActivePaths(t, pm2, 2, 5*time.Second)
	dur2, err := transferBulkTCP(t, br2.BoundAddrs()["tcp-bulk"], bulkBytes, nil)
	if err != nil {
		t.Fatalf("2-path striping transfer failed: %v", err)
	}
	ps2 := pm2.Stats()
	mpMbps := (float64(bulkBytes) * 8.0) / (dur2.Seconds() * 1_000_000.0)

	var nonTLS int
	for _, seg := range hub2.paths[0].c2s.snapshotCapture() {
		if !seg.startsTLS13 {
			nonTLS++
		}
	}
	for _, seg := range hub2.paths[1].c2s.snapshotCapture() {
		if !seg.startsTLS13 {
			nonTLS++
		}
	}

	t.Logf("[Phase 3 Shaping Bypass] Single-Path (30 Mbps cap): %.2f Mbps (overhead=%.3fx, fec=%.2f, retrans=%.2f%%) | 2-Path Active-Active Stripe (2x30 Mbps): %.2f Mbps (%.2fx single-path, overhead=%.3fx, fec=%.2f, retrans=%.2f%%, nonTLSSegs=%d, active_paths=%d, rst=%d)",
		singleMbps, ps1.WireOverheadRatio, ps1.FECRatio, ps1.RetransmitRate*100,
		mpMbps, mpMbps/singleMbps, ps2.WireOverheadRatio, ps2.FECRatio, ps2.RetransmitRate*100, nonTLS, ps2.ActivePaths, hub2.totalRSTs())
	for i, p := range ps2.PathStats {
		var tDrops, lDrops, s2cDrops uint64
		if i < len(hub2.paths) {
			tDrops = hub2.paths[i].c2s.droppedTail.Load()
			lDrops = hub2.paths[i].c2s.droppedLoss.Load()
			s2cDrops = hub2.paths[i].s2c.droppedLoss.Load() + hub2.paths[i].s2c.droppedTail.Load()
		}
		t.Logf("  path_id=%d family=%s srtt=%.1fms loss=%.2f%% btl_bw=%.2fMbps tx_pkts=%d tailDrops=%d lossDrops=%d s2cDrops=%d degraded=%v",
			p.PathID, p.Family, p.SRTTMs, p.LossRate*100, p.BtlBwMbps, p.TxPackets, tDrops, lDrops, s2cDrops, p.Degraded)
	}

	if ps2.ActivePaths != 2 || len(ps2.PathStats) != 2 {
		t.Fatalf("expected 2 active paths in PoolStats, got active=%d stats=%+v", ps2.ActivePaths, ps2.PathStats)
	}
	if ps2.PathStats[0].TxPackets < 100 || ps2.PathStats[1].TxPackets < 100 {
		t.Fatalf("expected traffic striped across both paths, got path0=%d path1=%d",
			ps2.PathStats[0].TxPackets, ps2.PathStats[1].TxPackets)
	}
	if mpMbps < minGoodputMbps {
		t.Fatalf("2-path striping goodput %.2f Mbps below %.2f Mbps target", mpMbps, minGoodputMbps)
	}
	if ps2.WireOverheadRatio > 1.25 {
		t.Fatalf("2-path wire overhead %.3fx exceeds 1.25x target", ps2.WireOverheadRatio)
	}
	if hub2.totalRSTs() != 0 {
		t.Fatalf("expected 0 RST leaks, got %d", hub2.totalRSTs())
	}

	// Verify GET /status exposes active_paths and path_stats[].
	resp, err := http.Get("http://" + statusSrv.Addr() + "/status")
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	defer resp.Body.Close()
	var snap status.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode /status: %v", err)
	}
	if snap.ActivePaths != 2 || len(snap.PathStats) != 2 {
		t.Fatalf("GET /status missing multipath telemetry: active_paths=%d path_stats=%+v", snap.ActivePaths, snap.PathStats)
	}
}

// TestPhase3_HitlessPathBlackhole drops Path 0 to 100% loss mid-transfer and proves the
// active TCP stream finishes 100% intact over Path 1 with 0 errors and < 1s adaptation.
func TestPhase3_HitlessPathBlackhole(t *testing.T) {
	bulkBytes := 6 * 1024 * 1024
	if isRaceBuild {
		bulkBytes = 3 * 1024 * 1024
	}

	hub, pm, br, _, _, _, clean := newPhase3Env(
		t,
		[]simMPPathSpec{
			{rtt: 90 * time.Millisecond, rateMbps: 50.0, queueBytes: 128 * 1024, lossRate: 0.01},
			{rtt: 90 * time.Millisecond, rateMbps: 50.0, queueBytes: 128 * 1024, lossRate: 0.01},
		},
		irconfig.StealthModeTLS13Real,
		irconfig.ProfileBalanced,
		irconfig.MultipathConfig{Enabled: true, Mode: irconfig.MultipathModeStripe, BondDualStack: true},
		irconfig.RecordCoalesceAuto,
		64,
	)
	defer clean()

	warmupPing(t, br.BoundAddrs()["tcp-ping"])
	waitForActivePaths(t, pm, 2, 5*time.Second)

	var (
		blackholeAt time.Time
		degradedAt  time.Time
		bhMu        sync.Mutex
		pollDone    = make(chan struct{})
	)

	dur, err := transferBulkTCP(t, br.BoundAddrs()["tcp-bulk"], bulkBytes, func() {
		bhMu.Lock()
		blackholeAt = time.Now()
		bhMu.Unlock()
		hub.paths[0].c2s.setBlackhole(true)
		hub.paths[0].s2c.setBlackhole(true)
		go func() {
			defer close(pollDone)
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				st := pm.Stats()
				for _, p := range st.PathStats {
					if p.PathID == 0 && p.Degraded {
						bhMu.Lock()
						degradedAt = time.Now()
						bhMu.Unlock()
						return
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	})
	if err != nil {
		t.Fatalf("hitless blackhole TCP transfer failed (should NOT drop stream!): %v", err)
	}
	<-pollDone

	bhMu.Lock()
	adaptDur := degradedAt.Sub(blackholeAt)
	gotDegraded := !degradedAt.IsZero()
	bhMu.Unlock()

	t.Logf("[Phase 3 Hitless Blackhole] Stream finished 100%% intact (%d bytes in %v) | Path 0 degraded=%v in %v | RST leaks=%d",
		bulkBytes, dur.Round(time.Millisecond), gotDegraded, adaptDur.Round(time.Millisecond), hub.totalRSTs())

	if !gotDegraded {
		t.Fatalf("expected Path 0 to be marked degraded after 100%% blackhole")
	}
	if adaptDur >= time.Second {
		t.Fatalf("Path 0 blackhole adaptation took %v, expected < 1s", adaptDur)
	}
	if hub.totalRSTs() != 0 {
		t.Fatalf("expected 0 RST leaks, got %d", hub.totalRSTs())
	}
}

// TestPhase3_EmergencyRedundantBlackout tests 2 paths each at 20% random loss + 100% SYN-drop
// (auto -> stateless_psk + rescue + redundant) and proves effective loss drops sharply (<= 7%),
// throughput improves over single-path emergency, with 0 crashes and 0 RST leaks.
func TestPhase3_EmergencyRedundantBlackout(t *testing.T) {
	bulkBytes := 1536 * 1024
	if isRaceBuild {
		bulkBytes = 768 * 1024
	}

	// 1. Single-path emergency baseline (20% loss + 100% SYN-drop).
	hub1, pm1, br1, _, _, _, clean1 := newPhase3Env(
		t,
		[]simMPPathSpec{{rtt: 90 * time.Millisecond, rateMbps: 40.0, queueBytes: 128 * 1024, lossRate: 0.20, dropSYN: true}},
		irconfig.StealthModeAuto,
		irconfig.ProfileRescue,
		irconfig.MultipathConfig{Enabled: false, Mode: irconfig.MultipathModeOff},
		irconfig.RecordCoalesceAuto,
		64,
	)
	warmupPing(t, br1.BoundAddrs()["tcp-ping"])
	dur1, err := transferBulkTCP(t, br1.BoundAddrs()["tcp-bulk"], bulkBytes, nil)
	if err != nil {
		clean1()
		t.Fatalf("single-path emergency baseline failed: %v", err)
	}
	ps1 := pm1.Stats()
	singleMbps := (float64(bulkBytes) * 8.0) / (dur1.Seconds() * 1_000_000.0)
	rst1 := hub1.totalRSTs()
	clean1()

	// 2. 2-Path Emergency Redundant Multi-Path (2 x 20% loss + 100% SYN-drop).
	hub2, pm2, br2, _, _, _, clean2 := newPhase3Env(
		t,
		[]simMPPathSpec{
			{rtt: 90 * time.Millisecond, rateMbps: 40.0, queueBytes: 128 * 1024, lossRate: 0.20, dropSYN: true},
			{rtt: 90 * time.Millisecond, rateMbps: 40.0, queueBytes: 128 * 1024, lossRate: 0.20, dropSYN: true},
		},
		irconfig.StealthModeAuto,
		irconfig.ProfileRescue,
		irconfig.MultipathConfig{Enabled: true, Mode: irconfig.MultipathModeRedundant, BondDualStack: true},
		irconfig.RecordCoalesceAuto,
		64,
	)
	defer clean2()

	warmupPing(t, br2.BoundAddrs()["tcp-ping"])
	waitForActivePaths(t, pm2, 2, 5*time.Second)
	dur2, err := transferBulkTCP(t, br2.BoundAddrs()["tcp-bulk"], bulkBytes, nil)
	if err != nil {
		t.Fatalf("2-path emergency redundant transfer failed: %v", err)
	}
	ps2 := pm2.Stats()
	redMbps := (float64(bulkBytes) * 8.0) / (dur2.Seconds() * 1_000_000.0)

	t.Logf("[Phase 3 Emergency Blackout 20%% Loss + 100%% SYN-Drop] Single-Path: %.2f Mbps (effLoss=%.2f%%, mode=%s, rst=%d) | 2-Path Redundant: %.2f Mbps (effLoss=%.2f%%, mode=%s, paths=%d, rst=%d)",
		singleMbps, ps1.LossRate*100, ps1.ActiveStealthMode, rst1,
		redMbps, ps2.LossRate*100, ps2.ActiveStealthMode, ps2.ActivePaths, hub2.totalRSTs())

	if ps2.ActiveStealthMode != irconfig.StealthModeStatelessPSK {
		t.Fatalf("expected auto fallback to stateless_psk under 100%% SYN-drop, got %q", ps2.ActiveStealthMode)
	}
	if ps2.ActivePaths != 2 {
		t.Fatalf("expected 2 active paths in redundant emergency mode, got %d", ps2.ActivePaths)
	}
	if ps2.LossRate > 0.07 {
		t.Fatalf("expected redundant effective post-dedup loss <= 7.0%%, got %.2f%%", ps2.LossRate*100)
	}
	if redMbps <= singleMbps {
		t.Fatalf("expected 2-path redundant emergency throughput (%.2f Mbps) to improve over single-path emergency (%.2f Mbps)", redMbps, singleMbps)
	}
	if rst1 != 0 || hub2.totalRSTs() != 0 {
		t.Fatalf("expected 0 RST leaks, got single=%d redundant=%d", rst1, hub2.totalRSTs())
	}
}

// TestPhase3_AntiMLDPI_Camouflage captures raw wire TCP segments during a clean (0% loss)
// tls13_real bulk + interactive transfer and verifies:
//   1. Multi-segment coalesced TLS records drop the 17 03 03 prefix ratio significantly (<= 65%).
//   2. Small control packets (<256B) show randomized wire-length variance (not a constant size).
//   3. SendBatch syscall amortization batches multiple segments per sendmmsg call.
//   4. Raising simulated loss to 2% automatically snaps back to 100% single-segment zero-HoL records.
func TestPhase3_AntiMLDPI_Camouflage(t *testing.T) {
	bulkBytes := 3 * 1024 * 1024

	hub, pm, br, _, _, getClientTrs, clean := newPhase3Env(
		t,
		[]simMPPathSpec{{rtt: 60 * time.Millisecond, rateMbps: 100.0, queueBytes: 256 * 1024, lossRate: 0.0}},
		irconfig.StealthModeTLS13Real,
		irconfig.ProfileBalanced,
		irconfig.MultipathConfig{Enabled: false, Mode: irconfig.MultipathModeOff},
		irconfig.RecordCoalesceAuto,
		64,
	)
	defer clean()

	addrs := br.BoundAddrs()
	warmupPing(t, addrs["tcp-ping"])

	// Phase A: Clean (0% loss) bulk + interactive transfer with wire capture enabled.
	hub.paths[0].c2s.startCapture()
	hub.paths[0].s2c.startCapture()

	if _, err := transferBulkTCP(t, addrs["tcp-bulk"], bulkBytes, nil); err != nil {
		t.Fatalf("clean bulk transfer failed: %v", err)
	}

	// Send 24 interactive 64B pings to collect small-packet wire-length distribution.
	pingConn, err := net.DialTimeout("tcp", addrs["tcp-ping"], 5*time.Second)
	if err != nil {
		t.Fatalf("dial ping: %v", err)
	}
	var pingReq, pingResp [64]byte
	for i := 0; i < 24; i++ {
		binary.BigEndian.PutUint64(pingReq[:8], uint64(i+1))
		_ = pingConn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := pingConn.Write(pingReq[:]); err != nil {
			t.Fatalf("ping write %d: %v", i, err)
		}
		if _, err := io.ReadFull(pingConn, pingResp[:]); err != nil {
			t.Fatalf("ping read %d: %v", i, err)
		}
	}
	_ = pingConn.Close()

	c2sClean := hub.paths[0].c2s.snapshotCapture()
	s2cClean := hub.paths[0].s2c.snapshotCapture()

	var bulkTotal, bulkWithTLS13 int
	for _, seg := range c2sClean {
		if seg.payloadLen >= 400 {
			bulkTotal++
			if seg.startsTLS13 {
				bulkWithTLS13++
			}
		}
	}
	cleanTLS13Frac := 1.0
	if bulkTotal > 0 {
		cleanTLS13Frac = float64(bulkWithTLS13) / float64(bulkTotal)
	}

	// Measure small-packet (<280B) wire-length distribution (ACKs + interactive control frames).
	var smallLens []float64
	distinctSmall := make(map[int]struct{})
	for _, seg := range append(c2sClean, s2cClean...) {
		if seg.payloadLen > 0 && seg.payloadLen < 280 && seg.startsTLS13 {
			smallLens = append(smallLens, float64(seg.payloadLen))
			distinctSmall[seg.payloadLen] = struct{}{}
		}
	}
	smallMean := 0.0
	for _, v := range smallLens {
		smallMean += v
	}
	if len(smallLens) > 0 {
		smallMean /= float64(len(smallLens))
	}
	smallVar := 0.0
	for _, v := range smallLens {
		d := v - smallMean
		smallVar += d * d
	}
	smallStddev := 0.0
	if len(smallLens) > 0 {
		smallStddev = math.Sqrt(smallVar / float64(len(smallLens)))
	}

	var batchCalls, batchSegs uint64
	for _, tr := range getClientTrs() {
		batchCalls += tr.batchSendCalls.Load()
		batchSegs += tr.batchSegs.Load()
	}

	// Phase B: Dynamically raise simulated loss to 2% -> coalescing MUST auto-snap back to 100% single-segment!
	hub.paths[0].c2s.setLossRate(0.02)
	hub.paths[0].s2c.setLossRate(0.02)

	// Warm up rolling loss detector so loss >= 1.0% is observed on the flow.
	if _, err := transferBulkTCP(t, addrs["tcp-bulk"], 512*1024, nil); err != nil {
		t.Fatalf("loss warmup transfer failed: %v", err)
	}

	hub.paths[0].c2s.startCapture()
	if _, err := transferBulkTCP(t, addrs["tcp-bulk"], 1024*1024, nil); err != nil {
		t.Fatalf("2%% loss bulk transfer failed: %v", err)
	}
	c2sLossy := hub.paths[0].c2s.snapshotCapture()

	var lossyBulkTotal, lossyBulkWithTLS13 int
	for _, seg := range c2sLossy {
		if seg.payloadLen >= 400 {
			lossyBulkTotal++
			if seg.startsTLS13 {
				lossyBulkWithTLS13++
			}
		}
	}
	lossyTLS13Frac := 0.0
	if lossyBulkTotal > 0 {
		lossyTLS13Frac = float64(lossyBulkWithTLS13) / float64(lossyBulkTotal)
	}

	ps := pm.Stats()
	t.Logf("[Phase 3 Anti-ML-DPI] 0%% loss bulk 17-03-03 prefix ratio=%.1f%% (%d/%d segs) | 2%% loss auto-snapback=%.1f%% (%d/%d segs) | Small-pkt PLD: n=%d distinct=%d mean=%.1fB stddev=%.2fB | SendBatch: %d segs in %d syscalls (%.2fx amort) | overhead=%.3fx",
		cleanTLS13Frac*100, bulkWithTLS13, bulkTotal,
		lossyTLS13Frac*100, lossyBulkWithTLS13, lossyBulkTotal,
		len(smallLens), len(distinctSmall), smallMean, smallStddev,
		batchSegs, batchCalls, float64(batchSegs)/math.Max(1, float64(batchCalls)),
		ps.WireOverheadRatio)

	if bulkTotal < 100 {
		t.Fatalf("expected >= 100 clean bulk segments captured, got %d", bulkTotal)
	}
	if cleanTLS13Frac > 0.65 {
		t.Fatalf("expected multi-segment coalescing to drop 17 03 03 bulk segment ratio <= 65%%, got %.1f%%", cleanTLS13Frac*100)
	}
	if batchCalls == 0 || batchSegs <= batchCalls {
		t.Fatalf("expected SendBatch syscall amortization (segs > calls > 0), got segs=%d calls=%d", batchSegs, batchCalls)
	}
	if len(smallLens) < 20 || len(distinctSmall) < 6 || smallStddev < 5.0 {
		t.Fatalf("expected randomized small-packet wire-length variance (distinct>=6, stddev>=5B), got n=%d distinct=%d stddev=%.2fB",
			len(smallLens), len(distinctSmall), smallStddev)
	}
	if lossyBulkTotal < 50 || lossyTLS13Frac < 0.98 {
		t.Fatalf("expected 2%% loss to auto-disable coalescing (100%% single-segment 17 03 03 records), got %.1f%% (%d/%d)",
			lossyTLS13Frac*100, lossyBulkWithTLS13, lossyBulkTotal)
	}
}
