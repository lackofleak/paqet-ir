//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/bridge"
	"paqet/internal/irconfig"
	"paqet/internal/pool"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
	"paqet/internal/stealth/wire"
)

// simWANLink models a realistic Iran <-> EU WAN bottleneck with:
//   - Fixed one-way propagation delay (e.g. 45ms each way => 90ms RTT)
//   - Bandwidth-limited serialization & bounded FIFO ISP router tail-drop queue (e.g. 100 Mbps, 128 KiB buffer)
//   - Independent random packet loss (e.g. 5% normal, 20% blackout)
//   - Optional 100% SYN drop (DPI emergency blackout simulation)
type wanInFlight struct {
	deliverAt time.Time
	seg       tcpstate.Segment
	deliver   func(tcpstate.Segment)
}

type simWANLink struct {
	oneWayDelay   time.Duration
	rateBytesPerS float64
	maxQueueBytes int
	lossRate      float64
	dropSYN       bool

	mu          sync.Mutex
	rng         *mrand.Rand
	nextFreeAt  time.Time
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

func newSimWANLink(oneWay time.Duration, rateMbps float64, maxQueueBytes int, lossRate float64, dropSYN bool, seed int64) *simWANLink {
	l := &simWANLink{
		oneWayDelay:   oneWay,
		rateBytesPerS: (rateMbps * 1_000_000.0) / 8.0,
		maxQueueBytes: maxQueueBytes,
		lossRate:      lossRate,
		dropSYN:       dropSYN,
		rng:           mrand.New(mrand.NewSource(seed)),
		pipeCh:        make(chan wanInFlight, 16384),
		closeCh:       make(chan struct{}),
	}
	l.wg.Add(1)
	go l.deliverLoop()
	return l
}

func (l *simWANLink) deliverLoop() {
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

func (l *simWANLink) transmit(seg tcpstate.Segment, deliver func(tcpstate.Segment)) {
	if l.closed.Load() {
		return
	}
	if seg.Flags.RST {
		l.rstCount.Add(1)
	}
	if l.dropSYN && seg.Flags.SYN {
		l.droppedSYN.Add(1)
		return
	}

	wireBytes := len(seg.Payload) + 66 // Ethernet(14)+IP(20)+TCP(32)
	l.txBytes.Add(uint64(wireBytes))

	isDataMode := len(seg.Payload) >= 5 && seg.Payload[0] == 0x17 && !seg.Flags.SYN && !seg.Flags.FIN && !seg.Flags.RST

	l.mu.Lock()
	if isDataMode && l.lossRate > 0 && l.rng.Float64() < l.lossRate {
		l.mu.Unlock()
		l.droppedLoss.Add(1)
		return
	}

	now := time.Now()
	if l.nextFreeAt.Before(now) {
		l.nextFreeAt = now
	}
	// Estimate current queued bytes from remaining serialization backlog.
	backlogDur := l.nextFreeAt.Sub(now)
	queued := int(backlogDur.Seconds() * l.rateBytesPerS)
	if isDataMode && l.maxQueueBytes > 0 && queued+wireBytes > l.maxQueueBytes {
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
	// Enqueue while holding l.mu so FIFO pipe order matches exact serialization order.
	select {
	case l.pipeCh <- wanInFlight{deliverAt: deliverAt, seg: cp, deliver: deliver}:
	default:
		l.droppedTail.Add(1)
	}
	l.mu.Unlock()
}

func (l *simWANLink) close() {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.closeCh)
	})
	l.wg.Wait()
}

type simWANHub struct {
	serverAddr netip.AddrPort
	c2s        *simWANLink
	s2c        *simWANLink

	mu       sync.RWMutex
	clients  map[netip.AddrPort]*simWANClientTr
	srvTr    *simWANServerTr
	nextPort uint32
}

func newSimWANHub(serverAddr netip.AddrPort, rtt time.Duration, rateMbps float64, queueBytes int, lossRate float64, dropSYN bool) *simWANHub {
	h := &simWANHub{
		serverAddr: serverAddr,
		c2s:        newSimWANLink(rtt/2, rateMbps, queueBytes, lossRate, dropSYN, 1001),
		s2c:        newSimWANLink(rtt/2, rateMbps, queueBytes, lossRate, dropSYN, 2002),
		clients:    make(map[netip.AddrPort]*simWANClientTr),
		nextPort:   47000,
	}
	h.srvTr = &simWANServerTr{
		hub:     h,
		local:   serverAddr,
		rxCh:    make(chan tcpstate.Segment, 8192),
		closeCh: make(chan struct{}),
	}
	return h
}

func (h *simWANHub) close() {
	h.c2s.close()
	h.s2c.close()
	_ = h.srvTr.Close()
}

func (h *simWANHub) newClient(ip netip.Addr) *simWANClientTr {
	port := uint16(atomic.AddUint32(&h.nextPort, 1))
	ap := netip.AddrPortFrom(ip.Unmap(), port)
	c := &simWANClientTr{
		hub:     h,
		local:   ap,
		rxCh:    make(chan tcpstate.Segment, 8192),
		closeCh: make(chan struct{}),
	}
	h.mu.Lock()
	h.clients[ap] = c
	h.mu.Unlock()
	return c
}

type simWANClientTr struct {
	hub       *simWANHub
	local     netip.AddrPort
	rxCh      chan tcpstate.Segment
	closeCh   chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
}

func (c *simWANClientTr) Send(seg tcpstate.Segment) error {
	if c.closed.Load() {
		return tcpstate.ErrClosed
	}
	c.hub.c2s.transmit(seg, func(s tcpstate.Segment) {
		select {
		case c.hub.srvTr.rxCh <- s:
		default:
		}
	})
	return nil
}

func (c *simWANClientTr) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-c.rxCh:
		return seg, nil
	case <-c.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (c *simWANClientTr) LocalAddr() netip.AddrPort { return c.local }
func (c *simWANClientTr) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}

type simWANServerTr struct {
	hub       *simWANHub
	local     netip.AddrPort
	rxCh      chan tcpstate.Segment
	closeCh   chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
}

func (s *simWANServerTr) Send(seg tcpstate.Segment) error {
	if s.closed.Load() {
		return tcpstate.ErrClosed
	}
	s.hub.mu.RLock()
	cli := s.hub.clients[seg.Remote]
	s.hub.mu.RUnlock()
	if cli == nil {
		return nil
	}
	s.hub.s2c.transmit(seg, func(d tcpstate.Segment) {
		select {
		case cli.rxCh <- d:
		default:
		}
	})
	return nil
}

func (s *simWANServerTr) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-s.rxCh:
		return seg, nil
	case <-s.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (s *simWANServerTr) LocalAddr() netip.AddrPort { return s.local }
func (s *simWANServerTr) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closeCh)
	})
	return nil
}

type abBenchResult struct {
	goodputMbps       float64
	wireOverheadRatio float64
	txWireBytes       uint64
	txPayloadBytes    uint64
	tailDrops         uint64
	udpP50JitterMs    float64
	udpP99JitterMs    float64
	udpDelivered      int
	udpTotal          int
	udpBypassPackets  uint64
}

func runIranEUScenario(t *testing.T, v13Phase1 bool) abBenchResult {
	t.Helper()

	cert, rootPool := generateE2ETestCert(t, "ab-bench.example.com")
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	// Start TCP sink backend (drains bulk bytes and replies 4-byte total received count).
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp sink: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			conn, err := tcpLn.Accept()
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

	// Start UDP echo backend.
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpPC.WriteTo(buf[:n], addr)
		}
	}()

	tcpTarget := tcpLn.Addr().String()
	udpTarget := udpPC.LocalAddr().String()

	// Simulated Iran <-> EU WAN: 90ms RTT, 100 Mbps bottleneck, 128 KiB ISP tail-drop buffer, 5% random loss.
	serverAP := netip.MustParseAddrPort("203.0.113.90:443")
	hub := newSimWANHub(serverAP, 90*time.Millisecond, 100.0, 128*1024, 0.05, false)
	defer hub.close()

	buildCfg := func(role string) *irconfig.Config {
		cfg := &irconfig.Config{
			Role:     role,
			Instance: "ab-bench",
			Network: irconfig.NetworkConfig{
				Mode:       irconfig.ModeIPv4,
				PeerIPv4:   "203.0.113.90",
				TunnelPort: 443,
				MTUIPv4:    irconfig.DefaultMTUIPv4,
				MTUIPv6:    irconfig.DefaultMTUIPv6,
			},
			Stealth: irconfig.StealthConfig{
				Mode:              irconfig.StealthModeTLS13Real,
				SNI:               "ab-bench.example.com",
				UTLSFingerprint:   "chrome",
				PSK:               pskHex,
				InitialPadPackets: irconfig.IntPtr(0),
			},
			Pool: irconfig.PoolConfig{Sessions: 1},
			Transport: irconfig.TransportConfig{
				Engine:  irconfig.EngineLegacyKCP,
				Profile: irconfig.ProfileBalanced,
			},
			AllowedTargets: []string{tcpTarget, udpTarget},
		}
		if v13Phase1 {
			cfg.Stealth.Cipher = irconfig.CipherAES128GCM
			cfg.Transport.PacingEnabled = irconfig.BoolPtr(true)
			cfg.Transport.MaxRateMbps = 85.0
			cfg.Transport.UDPMode = irconfig.UDPModeDatagram
			cfg.Transport.PLPMTUDEnabled = irconfig.BoolPtr(true)
		} else {
			// Exact v1.2 balanced baseline: unpaced nd=1, int=20, resend=2, nc=1, wnd=1024, ChaCha20, UDP stream.
			cfg.Stealth.Cipher = irconfig.CipherChaCha20Poly1305
			cfg.Transport.PacingEnabled = irconfig.BoolPtr(false)
			cfg.Transport.UDPMode = irconfig.UDPModeStream
			cfg.Transport.PLPMTUDEnabled = irconfig.BoolPtr(false)
			cfg.Transport.KCP = irconfig.KCPOverride{
				NoDelay:  irconfig.IntPtr(1),
				Interval: irconfig.IntPtr(20),
				Resend:   irconfig.IntPtr(2),
				NC:       irconfig.IntPtr(1),
				SndWnd:   irconfig.IntPtr(1024),
				RcvWnd:   irconfig.IntPtr(1024),
			}
		}
		if role == irconfig.RoleIran {
			cfg.Forwards = []irconfig.ForwardConfig{
				{Name: "tcp-bulk", Protocol: irconfig.ProtoTCP, Listen: "127.0.0.1:0", Target: tcpTarget},
				{Name: "udp-rt", Protocol: irconfig.ProtoUDP, Listen: "127.0.0.1:0", Target: udpTarget},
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
		IfaceMTU:    1500,
		BaseMTUIPv4: kharejCfg.Network.MTUIPv4,
		BaseMTUIPv6: kharejCfg.Network.MTUIPv6,
		StealthMode: kharejCfg.Stealth.Mode,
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

	srvRunner, err := pool.NewServerRunner(kharejCfg, srvPkt, pool.ServerOptions{IfaceMTU: 1500})
	if err != nil {
		t.Fatalf("NewServerRunner: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srvRunner.Start(ctx); err != nil {
		t.Fatalf("srvRunner.Start: %v", err)
	}
	defer srvRunner.Close()

	var lastPktConn atomic.Pointer[wire.StealthPacketConn]
	dialer := pool.SessionDialerFunc(func(dCtx context.Context, req pool.DialRequest) (*pool.StealthSession, error) {
		tr := hub.newClient(netip.MustParseAddr("198.51.100.90"))
		pOpts := pool.BuildPacerOptions(iranCfg, kcpParams)
		if v13Phase1 {
			pOpts.InitialRateMbps = 65.0
		}
		pktConn, err := wire.DialStealthPacketConn(dCtx, tr, wire.ClientConnOptions{
			RemoteAddr:  req.RemoteAddr,
			IfaceMTU:    1500,
			BaseMTUIPv4: iranCfg.Network.MTUIPv4,
			BaseMTUIPv6: iranCfg.Network.MTUIPv6,
			StealthMode: iranCfg.Stealth.Mode,
			TLS: tls13.ClientOptions{
				SNI:         iranCfg.Stealth.SNI,
				Fingerprint: iranCfg.Stealth.UTLSFingerprint,
				Cipher:      iranCfg.Stealth.EffectiveCipher(),
				PSK:         psk,
				RootCAs:     rootPool,
			},
			Pacing:  pOpts,
			PLPMTUD: pool.BuildPLPMTUDOptions(iranCfg),
		})
		if err != nil {
			_ = tr.Close()
			return nil, err
		}
		lastPktConn.Store(pktConn)
		return pool.NewClientSession(pktConn, pool.ClientSessionOptions{
			ID:         req.SessionID,
			Family:     req.Family,
			RemoteAddr: req.RemoteAddr,
			IfaceMTU:   1500,
			Config:     iranCfg,
		})
	})

	pm, err := pool.NewPoolManager(iranCfg, pool.PoolManagerOptions{Dialer: dialer})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	if err := pm.Start(ctx); err != nil {
		t.Fatalf("pm.Start: %v", err)
	}
	defer pm.Close()

	br, err := bridge.New(iranCfg.Forwards, pm, bridge.Options{})
	if err != nil {
		t.Fatalf("bridge.New: %v", err)
	}
	if err := br.Start(ctx); err != nil {
		t.Fatalf("br.Start: %v", err)
	}
	defer br.Close()

	addrs := br.BoundAddrs()

	// 1. Bulk TCP transfer (4 MiB) across 90ms RTT / 5% loss / 100 Mbps bottleneck.
	const bulkBytes = 4 * 1024 * 1024
	tcpConn, err := net.DialTimeout("tcp", addrs["tcp-bulk"], 5*time.Second)
	if err != nil {
		t.Fatalf("dial tcp-bulk: %v", err)
	}
	startBulk := time.Now()
	chunk := bytes.Repeat([]byte{0x6B}, 32*1024)
	rem := bulkBytes
	for rem > 0 {
		n := len(chunk)
		if rem < n {
			n = rem
		}
		if _, err := tcpConn.Write(chunk[:n]); err != nil {
			t.Fatalf("bulk write: %v", err)
		}
		rem -= n
	}
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var ackBytes [8]byte
	if _, err := io.ReadFull(tcpConn, ackBytes[:]); err != nil {
		t.Fatalf("bulk ack read: %v", err)
	}
	bulkDur := time.Since(startBulk)
	_ = tcpConn.Close()

	if gotBytes := binary.BigEndian.Uint64(ackBytes[:]); gotBytes != bulkBytes {
		t.Fatalf("bulk sink received %d bytes, want %d", gotBytes, bulkBytes)
	}

	psBulk := pm.Stats()
	goodputMbps := (float64(bulkBytes) * 8.0) / (bulkDur.Seconds() * 1_000_000.0)
	wireOverhead := psBulk.WireOverheadRatio
	tailDrops := hub.c2s.droppedTail.Load()

	// 2. UDP interactive probe stream (50 packets @ 20ms spacing, 200B each) measuring p50 & p99 jitter.
	udpConn, err := net.DialTimeout("udp", addrs["udp-rt"], 5*time.Second)
	if err != nil {
		t.Fatalf("dial udp-rt: %v", err)
	}
	defer udpConn.Close()

	// Warm up NAT entry (retrying once if the initial unreliable packet is dropped on the 5% lossy wire).
	warm := make([]byte, 200)
	binary.BigEndian.PutUint64(warm[:8], 0)
	tmp := make([]byte, 512)
	for attempt := 0; attempt < 5; attempt++ {
		_ = udpConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		_, _ = udpConn.Write(warm)
		if _, err := udpConn.Read(tmp); err == nil {
			break
		}
	}
	_ = udpConn.SetReadDeadline(time.Time{})

	const numProbes = 50
	var rtts []float64
	var rttMu sync.Mutex
	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		buf := make([]byte, 512)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
			n, err := udpConn.Read(buf)
			if err != nil {
				return
			}
			if n >= 8 {
				sentNs := int64(binary.BigEndian.Uint64(buf[:8]))
				if sentNs > 0 {
					rttMs := float64(time.Since(time.Unix(0, sentNs)).Microseconds()) / 1000.0
					rttMu.Lock()
					rtts = append(rtts, rttMs)
					rttMu.Unlock()
				}
			}
		}
	}()

	for i := 0; i < numProbes; i++ {
		pkt := make([]byte, 200)
		binary.BigEndian.PutUint64(pkt[:8], uint64(time.Now().UnixNano()))
		_, _ = udpConn.Write(pkt)
		time.Sleep(20 * time.Millisecond)
	}
	<-rxDone

	var jitters []float64
	for i := 1; i < len(rtts); i++ {
		jitters = append(jitters, math.Abs(rtts[i]-rtts[i-1]))
	}
	sort.Float64s(jitters)
	p50 := percentile(jitters, 0.50)
	p99 := percentile(jitters, 0.99)

	psFinal := pm.Stats()
	var plpmtudMTU int
	if pc := lastPktConn.Load(); pc != nil {
		plpmtudMTU = pc.MaxKCPPayload(serverAP)
	}
	_ = plpmtudMTU

	return abBenchResult{
		goodputMbps:       goodputMbps,
		wireOverheadRatio: wireOverhead,
		txWireBytes:       psBulk.TxWireBytes,
		txPayloadBytes:    psBulk.TxPayloadBytes,
		tailDrops:         tailDrops,
		udpP50JitterMs:    p50,
		udpP99JitterMs:    p99,
		udpDelivered:      len(rtts),
		udpTotal:          numProbes,
		udpBypassPackets:  psFinal.UDPBypassPackets,
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func TestPhase1_IranEU_ABBenchmark(t *testing.T) {
	before := runIranEUScenario(t, false)
	after := runIranEUScenario(t, true)

	t.Logf("=== Iran<->EU Simulated WAN (90ms RTT, 5%% loss, 100 Mbps, 128 KiB queue) ===")
	t.Logf("BEFORE (v1.2 unpaced balanced + ChaCha20 + UDP stream): Goodput=%.2f Mbps | WireOverhead=%.3fx (wire=%d payload=%d tailDrops=%d) | UDP Jitter p50=%.2fms p99=%.2fms (delivered=%d/%d)",
		before.goodputMbps, before.wireOverheadRatio, before.txWireBytes, before.txPayloadBytes, before.tailDrops,
		before.udpP50JitterMs, before.udpP99JitterMs, before.udpDelivered, before.udpTotal)
	t.Logf("AFTER  (v1.3 paced balanced + AES-128-GCM + PLPMTUD + UDP bypass): Goodput=%.2f Mbps | WireOverhead=%.3fx (wire=%d payload=%d tailDrops=%d) | UDP Jitter p50=%.2fms p99=%.2fms (delivered=%d/%d bypassPkts=%d)",
		after.goodputMbps, after.wireOverheadRatio, after.txWireBytes, after.txPayloadBytes, after.tailDrops,
		after.udpP50JitterMs, after.udpP99JitterMs, after.udpDelivered, after.udpTotal, after.udpBypassPackets)

	if after.wireOverheadRatio > 1.25 {
		t.Fatalf("Phase 1 balanced wire overhead ratio %.3fx exceeded target <= 1.25x", after.wireOverheadRatio)
	}
	if after.goodputMbps <= before.goodputMbps {
		if raceEnabled {
			t.Logf("skipping strict v1.3 > v1.2 goodput assertion under -race (v1.3=%.2f Mbps vs v1.2=%.2f Mbps)", after.goodputMbps, before.goodputMbps)
		} else {
			t.Fatalf("Phase 1 goodput (%.2f Mbps) did not improve over v1.2 baseline (%.2f Mbps)", after.goodputMbps, before.goodputMbps)
		}
	}
	if after.udpBypassPackets == 0 {
		t.Fatal("expected UDP bypass packets > 0 in Phase 1 run")
	}
	if after.udpP99JitterMs >= before.udpP99JitterMs {
		t.Fatalf("Phase 1 UDP p99 jitter (%.2f ms) did not drop vs stream-mode UDP (%.2f ms)", after.udpP99JitterMs, before.udpP99JitterMs)
	}
}

func TestPhase1_Emergency_20PctLoss_SYNDrop(t *testing.T) {
	cert, rootPool := generateE2ETestCert(t, "emergency-p1.example.com")
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	// Start TCP echo backend.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpTarget := tcpLn.Addr().String()

	// Extreme censorship blackout: 100% SYN drop + 20% random packet loss + 90ms RTT!
	serverAP := netip.MustParseAddrPort("203.0.113.99:443")
	hub := newSimWANHub(serverAP, 90*time.Millisecond, 50.0, 256*1024, 0.20, true)
	defer hub.close()

	kharejCfg := &irconfig.Config{
		Role:     irconfig.RoleKharej,
		Instance: "emerg-kharej",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeIPv4,
			PeerIPv4:   "198.51.100.99",
			TunnelPort: 443,
			MTUIPv4:    1320,
		},
		Stealth: irconfig.StealthConfig{
			Mode:   irconfig.StealthModeAuto,
			Cipher: irconfig.CipherAuto,
			SNI:    "emergency-p1.example.com",
			PSK:    pskHex,
		},
		Transport: irconfig.TransportConfig{
			Profile:         irconfig.ProfileRescue,
			MinSurvivalMbps: 5.0,
		},
		AllowedTargets: []string{tcpTarget},
	}
	kharejCfg.ApplyDefaults()

	iranCfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "emerg-iran",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeIPv4,
			PeerIPv4:   "203.0.113.99",
			TunnelPort: 443,
			MTUIPv4:    1320,
		},
		Stealth: irconfig.StealthConfig{
			Mode:   irconfig.StealthModeAuto,
			Cipher: irconfig.CipherAuto,
			SNI:    "emergency-p1.example.com",
			PSK:    pskHex,
		},
		Pool: irconfig.PoolConfig{Sessions: 1},
		Transport: irconfig.TransportConfig{
			Profile:         irconfig.ProfileRescue,
			MinSurvivalMbps: 5.0,
		},
		Forwards: []irconfig.ForwardConfig{
			{Name: "tcp-emerg", Protocol: irconfig.ProtoTCP, Listen: "127.0.0.1:0", Target: tcpTarget},
		},
	}
	iranCfg.ApplyDefaults()
	kcpParams, _ := iranCfg.Transport.ResolveKCPParams()

	// Verify rescue profile locks PLPMTUD off.
	if iranCfg.Transport.PLPMTUDEnabledValue() {
		t.Fatal("rescue profile must disable PLPMTUD")
	}

	srvPkt, err := wire.NewServerStealthPacketConn(hub.srvTr, wire.ServerConnOptions{
		IfaceMTU:    1500,
		BaseMTUIPv4: 1320,
		StealthMode: irconfig.StealthModeAuto,
		TLS: tls13.ServerOptions{
			PSK:            psk,
			Cipher:         irconfig.CipherAuto,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
		},
		Pacing:  pool.BuildPacerOptions(kharejCfg, kcpParams),
		PLPMTUD: pool.BuildPLPMTUDOptions(kharejCfg),
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}
	srvRunner, err := pool.NewServerRunner(kharejCfg, srvPkt, pool.ServerOptions{IfaceMTU: 1500})
	if err != nil {
		t.Fatalf("NewServerRunner: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := srvRunner.Start(ctx); err != nil {
		t.Fatalf("srvRunner.Start: %v", err)
	}
	defer srvRunner.Close()

	dialer := pool.SessionDialerFunc(func(dCtx context.Context, req pool.DialRequest) (*pool.StealthSession, error) {
		pktConn, err := wire.DialAutoStealthPacketConn(dCtx, func() (wire.RawTransport, error) {
			return hub.newClient(netip.MustParseAddr("198.51.100.99")), nil
		}, wire.ClientConnOptions{
			RemoteAddr:              req.RemoteAddr,
			IfaceMTU:                1500,
			BaseMTUIPv4:             1320,
			StealthMode:             req.StealthMode,
			AutoTLSHandshakeTimeout: 600 * time.Millisecond,
			HandshakeOpts: tcpstate.HandshakeConnOptions{
				InitialRTO: 150 * time.Millisecond,
			},
			StatelessRetryInterval: 100 * time.Millisecond,
			TLS: tls13.ClientOptions{
				SNI:         iranCfg.Stealth.SNI,
				Fingerprint: "chrome",
				Cipher:      irconfig.CipherAuto,
				PSK:         psk,
				RootCAs:     rootPool,
			},
			Pacing:  pool.BuildPacerOptions(iranCfg, kcpParams),
			PLPMTUD: pool.BuildPLPMTUDOptions(iranCfg),
		})
		if err != nil {
			return nil, err
		}
		return pool.NewClientSession(pktConn, pool.ClientSessionOptions{
			ID:         req.SessionID,
			Family:     req.Family,
			RemoteAddr: req.RemoteAddr,
			IfaceMTU:   1500,
			Config:     iranCfg,
		})
	})

	pm, err := pool.NewPoolManager(iranCfg, pool.PoolManagerOptions{Dialer: dialer})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	if err := pm.Start(ctx); err != nil {
		t.Fatalf("pm.Start: %v", err)
	}
	defer pm.Close()

	br, err := bridge.New(iranCfg.Forwards, pm, bridge.Options{})
	if err != nil {
		t.Fatalf("bridge.New: %v", err)
	}
	if err := br.Start(ctx); err != nil {
		t.Fatalf("br.Start: %v", err)
	}
	defer br.Close()

	// Transfer 128 KiB bidirectionally under 100% SYN-drop + 20% random packet loss!
	conn, err := net.DialTimeout("tcp", br.BoundAddrs()["tcp-emerg"], 10*time.Second)
	if err != nil {
		t.Fatalf("dial tcp-emerg: %v", err)
	}
	defer conn.Close()

	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)
	errCh := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- err
	}()
	echoed, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echoed under 20%% loss: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("write under 20%% loss: %v", werr)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("payload integrity mismatch under 20%% loss: got %d bytes, want %d", len(echoed), len(payload))
	}

	ps := pm.Stats()
	if ps.ActiveStealthMode != irconfig.StealthModeStatelessPSK {
		t.Fatalf("expected auto fallback to stateless_psk under 100%% SYN-drop, got %q", ps.ActiveStealthMode)
	}
	if hub.c2s.droppedSYN.Load() == 0 {
		t.Fatal("expected SYN drops to have been simulated")
	}
	if hub.c2s.rstCount.Load() != 0 || hub.s2c.rstCount.Load() != 0 {
		t.Fatalf("expected 0 RST leaks, got c2s=%d s2c=%d", hub.c2s.rstCount.Load(), hub.s2c.rstCount.Load())
	}
	t.Logf("Emergency 20%% loss + 100%% SYN-drop PASS: mode=%s synDrops=%d dataDrops=%d rstLeaks=0 pacedPkts=%d",
		ps.ActiveStealthMode, hub.c2s.droppedSYN.Load(), hub.c2s.droppedLoss.Load()+hub.s2c.droppedLoss.Load(), ps.PacedPackets)
}
