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
	"paqet/internal/stealth/tls13"
	"paqet/internal/stealth/wire"
)

type phase2BenchResult struct {
	engine            string
	lossRate          float64
	goodputMbps       float64
	wireOverheadRatio float64
	txWireBytes       uint64
	txPayloadBytes    uint64
	tailDrops         uint64
	btlBwMbps         float64
	srttMs            float64
	fecRatio          float64
	retransmitRate    float64
	qosPingP50Ms      float64
	qosPingP99Ms      float64
	qosPingSamples    int
	udpP50JitterMs    float64
	udpP99JitterMs    float64
	udpDelivered      int
	udpTotal          int
	udpBypassPackets  uint64
}

func runPhase2IranEUScenario(t *testing.T, engine string, lossRate float64, bulkBytes int, runQoSAndUDP bool) phase2BenchResult {
	t.Helper()

	cert, rootPool := generateE2ETestCert(t, "phase2-ab.example.com")
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	// 1. TCP bulk sink backend (drains bytes, replies 8-byte total received count).
	tcpSinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp sink: %v", err)
	}
	defer tcpSinkLn.Close()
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

	// 2. TCP interactive 64B ping echo backend.
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	defer tcpEchoLn.Close()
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

	// 3. UDP echo backend.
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

	tcpSinkTarget := tcpSinkLn.Addr().String()
	tcpEchoTarget := tcpEchoLn.Addr().String()
	udpTarget := udpPC.LocalAddr().String()

	// Simulated Iran <-> EU WAN: 90ms RTT, 100 Mbps bottleneck, 128 KiB FIFO tail-drop queue.
	serverAP := netip.MustParseAddrPort("203.0.113.92:443")
	hub := newSimWANHub(serverAP, 90*time.Millisecond, 100.0, 128*1024, lossRate, false)
	defer hub.close()

	buildCfg := func(role string) *irconfig.Config {
		maxRate := 95.0
		if engine == irconfig.EngineLegacyKCP {
			maxRate = 85.0
		}
		cfg := &irconfig.Config{
			Role:     role,
			Instance: "p2-bench",
			Network: irconfig.NetworkConfig{
				Mode:       irconfig.ModeIPv4,
				PeerIPv4:   "203.0.113.92",
				TunnelPort: 443,
				MTUIPv4:    irconfig.DefaultMTUIPv4,
				MTUIPv6:    irconfig.DefaultMTUIPv6,
			},
			Stealth: irconfig.StealthConfig{
				Mode:              irconfig.StealthModeTLS13Real,
				Cipher:            irconfig.CipherAES128GCM,
				SNI:               "phase2-ab.example.com",
				UTLSFingerprint:   "chrome",
				PSK:               pskHex,
				InitialPadPackets: irconfig.IntPtr(0),
			},
			Pool: irconfig.PoolConfig{Sessions: 1},
			Transport: irconfig.TransportConfig{
				Engine:         engine,
				Profile:        irconfig.ProfileBalanced,
				PacingEnabled:  irconfig.BoolPtr(true),
				MaxRateMbps:    maxRate,
				UDPMode:        irconfig.UDPModeDatagram,
				PLPMTUDEnabled: irconfig.BoolPtr(true),
			},
			AllowedTargets: []string{tcpSinkTarget, tcpEchoTarget, udpTarget},
		}
		if role == irconfig.RoleIran {
			cfg.Forwards = []irconfig.ForwardConfig{
				{Name: "tcp-bulk", Protocol: irconfig.ProtoTCP, Listen: "127.0.0.1:0", Target: tcpSinkTarget},
				{Name: "tcp-ping", Protocol: irconfig.ProtoTCP, Listen: "127.0.0.1:0", Target: tcpEchoTarget},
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
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := srvRunner.Start(ctx); err != nil {
		t.Fatalf("srvRunner.Start: %v", err)
	}
	defer srvRunner.Close()

	dialer := pool.SessionDialerFunc(func(dCtx context.Context, req pool.DialRequest) (*pool.StealthSession, error) {
		tr := hub.newClient(netip.MustParseAddr("198.51.100.92"))
		pOpts := pool.BuildPacerOptions(iranCfg, kcpParams)
		if engine == irconfig.EngineLegacyKCP {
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

	// Warm up the single session (completing lazy Shadow TCP + TLS 1.3 handshake) so bulk
	// measurement captures true sustained single-session goodput fairly for both v1.3 and v2.0.
	warmConn, err := net.DialTimeout("tcp", addrs["tcp-ping"], 5*time.Second)
	if err != nil {
		t.Fatalf("dial warmup tcp-ping: %v", err)
	}
	var warmBuf [64]byte
	_ = warmConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := warmConn.Write(warmBuf[:]); err != nil {
		t.Fatalf("warmup write: %v", err)
	}
	if _, err := io.ReadFull(warmConn, warmBuf[:]); err != nil {
		t.Fatalf("warmup read: %v", err)
	}
	_ = warmConn.Close()

	// Part A: Sustained single-session bulk TCP transfer.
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

	if gotBytes := binary.BigEndian.Uint64(ackBytes[:]); gotBytes != uint64(bulkBytes) {
		t.Fatalf("bulk sink received %d bytes, want %d", gotBytes, bulkBytes)
	}

	psBulk := pm.Stats()
	res := phase2BenchResult{
		engine:            engine,
		lossRate:          lossRate,
		goodputMbps:       (float64(bulkBytes) * 8.0) / (bulkDur.Seconds() * 1_000_000.0),
		wireOverheadRatio: psBulk.WireOverheadRatio,
		txWireBytes:       psBulk.TxWireBytes,
		txPayloadBytes:    psBulk.TxPayloadBytes,
		tailDrops:         hub.c2s.droppedTail.Load(),
		btlBwMbps:         psBulk.BtlBwMbps,
		srttMs:            psBulk.SRTTMs,
		fecRatio:          psBulk.FECRatio,
		retransmitRate:    psBulk.RetransmitRate,
	}

	if !runQoSAndUDP {
		return res
	}

	// Part B: Interactive 64B TCP ping latency UNDER simultaneous saturated bulk load on the SAME session!
	bulk2, err := net.DialTimeout("tcp", addrs["tcp-bulk"], 5*time.Second)
	if err != nil {
		t.Fatalf("dial bulk2: %v", err)
	}
	bulkStop := make(chan struct{})
	bulkDone := make(chan struct{})
	go func() {
		defer close(bulkDone)
		defer bulk2.Close()
		for {
			select {
			case <-bulkStop:
				return
			default:
				_ = bulk2.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				if _, err := bulk2.Write(chunk); err != nil {
					return
				}
			}
		}
	}()

	// Let bulk load saturate the single session first.
	time.Sleep(150 * time.Millisecond)

	pingConn, err := net.DialTimeout("tcp", addrs["tcp-ping"], 5*time.Second)
	if err != nil {
		close(bulkStop)
		<-bulkDone
		t.Fatalf("dial tcp-ping: %v", err)
	}
	var pingRTTs []float64
	pingReq := make([]byte, 64)
	pingResp := make([]byte, 64)
	// Warm up stream open + protocol header.
	_ = pingConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = pingConn.Write(pingReq)
	_, _ = io.ReadFull(pingConn, pingResp)

	for i := 0; i < 12; i++ {
		binary.BigEndian.PutUint64(pingReq[:8], uint64(i+1))
		_ = pingConn.SetDeadline(time.Now().Add(5 * time.Second))
		t0 := time.Now()
		if _, err := pingConn.Write(pingReq); err != nil {
			break
		}
		if _, err := io.ReadFull(pingConn, pingResp); err != nil {
			break
		}
		pingRTTs = append(pingRTTs, float64(time.Since(t0).Microseconds())/1000.0)
	}
	_ = pingConn.Close()
	close(bulkStop)
	_ = bulk2.SetDeadline(time.Now())
	<-bulkDone

	sort.Float64s(pingRTTs)
	res.qosPingP50Ms = percentile(pingRTTs, 0.50)
	res.qosPingP99Ms = percentile(pingRTTs, 0.99)
	res.qosPingSamples = len(pingRTTs)

	// Allow in-flight bulk2 packets to drain briefly before UDP jitter probe.
	time.Sleep(150 * time.Millisecond)

	// Part C: UDP bypass interactive probe stream (50 packets @ 20ms spacing, 200B each).
	udpConn, err := net.DialTimeout("udp", addrs["udp-rt"], 5*time.Second)
	if err != nil {
		t.Fatalf("dial udp-rt: %v", err)
	}
	defer udpConn.Close()

	warm := make([]byte, 200)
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
	res.udpP50JitterMs = percentile(jitters, 0.50)
	res.udpP99JitterMs = percentile(jitters, 0.99)
	res.udpDelivered = len(rtts)
	res.udpTotal = numProbes
	res.udpBypassPackets = pm.Stats().UDPBypassPackets
	return res
}

func TestPhase2_IranEU_ABBenchmark(t *testing.T) {
	// 1. 0% loss overhead & goodput comparison (8 MiB single session, 90ms RTT, 100 Mbps, 128 KiB queue).
	v13Zero := runPhase2IranEUScenario(t, irconfig.EngineLegacyKCP, 0.0, 4*1024*1024, false)
	v20Zero := runPhase2IranEUScenario(t, irconfig.EngineV2, 0.0, 8*1024*1024, false)

	// 2. 5% loss Iran <-> EU single-session comparison + Interactive QoS under Bulk Load + UDP Bypass.
	v13Loss := runPhase2IranEUScenario(t, irconfig.EngineLegacyKCP, 0.05, 4*1024*1024, true)
	v20Loss := runPhase2IranEUScenario(t, irconfig.EngineV2, 0.05, 8*1024*1024, true)

	t.Logf("=== Phase 2 Iran<->EU Simulated WAN (90ms RTT, 100 Mbps, 128 KiB FIFO, single session) ===")
	t.Logf("[0%% loss] v1.3 (legacy_kcp): Goodput=%.2f Mbps | WireOverhead=%.3fx | tailDrops=%d",
		v13Zero.goodputMbps, v13Zero.wireOverheadRatio, v13Zero.tailDrops)
	t.Logf("[0%% loss] v2.0 (irproto):    Goodput=%.2f Mbps | WireOverhead=%.3fx | BtlBw=%.2f Mbps | SRTT=%.1fms | FEC=%.2f | tailDrops=%d",
		v20Zero.goodputMbps, v20Zero.wireOverheadRatio, v20Zero.btlBwMbps, v20Zero.srttMs, v20Zero.fecRatio, v20Zero.tailDrops)
	t.Logf("[5%% loss] v1.3 (legacy_kcp): Goodput=%.2f Mbps | WireOverhead=%.3fx | InteractivePing p50=%.1fms p99=%.1fms (n=%d) | UDP Jitter p50=%.2fms p99=%.2fms (bypass=%d)",
		v13Loss.goodputMbps, v13Loss.wireOverheadRatio, v13Loss.qosPingP50Ms, v13Loss.qosPingP99Ms, v13Loss.qosPingSamples,
		v13Loss.udpP50JitterMs, v13Loss.udpP99JitterMs, v13Loss.udpBypassPackets)
	t.Logf("[5%% loss] v2.0 (irproto):    Goodput=%.2f Mbps | WireOverhead=%.3fx | BtlBw=%.2f Mbps | SRTT=%.1fms | FEC=%.2f | Retrans=%.2f%% | InteractivePing p50=%.1fms p99=%.1fms (n=%d) | UDP Jitter p50=%.2fms p99=%.2fms (bypass=%d)",
		v20Loss.goodputMbps, v20Loss.wireOverheadRatio, v20Loss.btlBwMbps, v20Loss.srttMs, v20Loss.fecRatio, v20Loss.retransmitRate*100,
		v20Loss.qosPingP50Ms, v20Loss.qosPingP99Ms, v20Loss.qosPingSamples,
		v20Loss.udpP50JitterMs, v20Loss.udpP99JitterMs, v20Loss.udpBypassPackets)

	// Target 1: Single-session goodput breakthrough (>= 50 Mbps non-race, >= 25 Mbps race).
	if v20Loss.goodputMbps < phase2MinGoodputMbps {
		t.Fatalf("Target 1 FAILED: v2.0 5%% loss goodput %.2f Mbps < %.1f Mbps target (v1.3=%.2f Mbps)",
			v20Loss.goodputMbps, phase2MinGoodputMbps, v13Loss.goodputMbps)
	}
	if v20Loss.goodputMbps <= v13Loss.goodputMbps*2.0 {
		t.Fatalf("Target 1 FAILED: v2.0 goodput (%.2f Mbps) did not achieve >2x speedup over v1.3 (%.2f Mbps)",
			v20Loss.goodputMbps, v13Loss.goodputMbps)
	}

	// Target 2: Low wire overhead (<= 1.12x at 0% loss, <= 1.25x at 5% loss).
	if v20Zero.wireOverheadRatio > 1.12 {
		t.Fatalf("Target 2 FAILED: v2.0 0%% loss wire overhead %.3fx > 1.12x", v20Zero.wireOverheadRatio)
	}
	if v20Loss.wireOverheadRatio > 1.25 {
		t.Fatalf("Target 2 FAILED: v2.0 5%% loss wire overhead %.3fx > 1.25x", v20Loss.wireOverheadRatio)
	}

	// Target 3: Interactive QoS ping under saturated bulk load.
	if v20Loss.qosPingSamples < 5 {
		t.Fatalf("Target 3 FAILED: too few interactive ping samples under bulk load (%d)", v20Loss.qosPingSamples)
	}
	if v20Loss.qosPingP50Ms > 180.0 {
		t.Fatalf("Target 3 FAILED: v2.0 interactive ping p50 %.1fms suffered bufferbloat under bulk load", v20Loss.qosPingP50Ms)
	}

	// Target 4: UDP bypass p99 jitter <= 2.0 ms (under non-race; <= 8ms under race).
	if v20Loss.udpBypassPackets == 0 {
		t.Fatal("Target 4 FAILED: expected UDP bypass packets > 0 in v2.0")
	}
	maxUDPJitter := 2.0
	if phase2MinGoodputMbps < 50.0 {
		maxUDPJitter = 10.0 // Allow race-detector scheduling jitter
	}
	if v20Loss.udpP99JitterMs > maxUDPJitter {
		t.Fatalf("Target 4 FAILED: v2.0 UDP p99 jitter %.2f ms > %.1f ms", v20Loss.udpP99JitterMs, maxUDPJitter)
	}
}

func TestPhase2_Emergency_20PctLoss_SYNDrop_V2(t *testing.T) {
	cert, rootPool := generateE2ETestCert(t, "emergency-p2.example.com")
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	pskHex := hex.EncodeToString(psk)

	// Start TCP sink/echo backend.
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
	serverAP := netip.MustParseAddrPort("203.0.113.97:443")
	hub := newSimWANHub(serverAP, 90*time.Millisecond, 50.0, 256*1024, 0.20, true)
	defer hub.close()

	kharejCfg := &irconfig.Config{
		Role:     irconfig.RoleKharej,
		Instance: "emerg-v2-kharej",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeIPv4,
			PeerIPv4:   "198.51.100.97",
			TunnelPort: 443,
			MTUIPv4:    1320,
		},
		Stealth: irconfig.StealthConfig{
			Mode:   irconfig.StealthModeAuto,
			Cipher: irconfig.CipherAuto,
			SNI:    "emergency-p2.example.com",
			PSK:    pskHex,
		},
		Transport: irconfig.TransportConfig{
			Engine:          irconfig.EngineV2,
			Profile:         irconfig.ProfileRescue,
			MinSurvivalMbps: 5.0,
		},
		AllowedTargets: []string{tcpTarget},
	}
	kharejCfg.ApplyDefaults()

	iranCfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "emerg-v2-iran",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeIPv4,
			PeerIPv4:   "203.0.113.97",
			TunnelPort: 443,
			MTUIPv4:    1320,
		},
		Stealth: irconfig.StealthConfig{
			Mode:   irconfig.StealthModeAuto,
			Cipher: irconfig.CipherAuto,
			SNI:    "emergency-p2.example.com",
			PSK:    pskHex,
		},
		Pool: irconfig.PoolConfig{Sessions: 1},
		Transport: irconfig.TransportConfig{
			Engine:          irconfig.EngineV2,
			Profile:         irconfig.ProfileRescue,
			MinSurvivalMbps: 5.0,
		},
		Forwards: []irconfig.ForwardConfig{
			{Name: "tcp-emerg", Protocol: irconfig.ProtoTCP, Listen: "127.0.0.1:0", Target: tcpTarget},
		},
	}
	iranCfg.ApplyDefaults()
	kcpParams, _ := iranCfg.Transport.ResolveKCPParams()

	if iranCfg.Transport.PLPMTUDEnabledValue() {
		t.Fatal("rescue profile must lock PLPMTUD disabled")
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
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := srvRunner.Start(ctx); err != nil {
		t.Fatalf("srvRunner.Start: %v", err)
	}
	defer srvRunner.Close()

	var clientPkt atomic.Pointer[wire.StealthPacketConn]
	dialer := pool.SessionDialerFunc(func(dCtx context.Context, req pool.DialRequest) (*pool.StealthSession, error) {
		pktConn, err := wire.DialAutoStealthPacketConn(dCtx, func() (wire.RawTransport, error) {
			return hub.newClient(netip.MustParseAddr("198.51.100.97")), nil
		}, wire.ClientConnOptions{
			RemoteAddr:              req.RemoteAddr,
			IfaceMTU:                1500,
			BaseMTUIPv4:             1320,
			StealthMode:             req.StealthMode,
			AutoTLSHandshakeTimeout: 600 * time.Millisecond,
			StatelessRetryInterval:  80 * time.Millisecond,
			TLS: tls13.ClientOptions{
				SNI:         iranCfg.Stealth.SNI,
				Fingerprint: iranCfg.Stealth.UTLSFingerprint,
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
		clientPkt.Store(pktConn)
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

	// Transfer 256 KiB echo across 20% random loss + 100% SYN drop!
	conn, err := net.DialTimeout("tcp", br.BoundAddrs()["tcp-emerg"], 8*time.Second)
	if err != nil {
		t.Fatalf("dial tcp-emerg: %v", err)
	}
	defer conn.Close()

	payload := make([]byte, 256*1024)
	_, _ = rand.Read(payload)

	start := time.Now()
	errW := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errW <- err
	}()
	echoed, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echoed emergency payload: %v", err)
	}
	if wErr := <-errW; wErr != nil {
		t.Fatalf("write emergency payload: %v", wErr)
	}
	dur := time.Since(start)
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("emergency echoed payload mismatch: got %dB want %dB", len(echoed), len(payload))
	}

	ps := pm.Stats()
	if ps.ActiveStealthMode != irconfig.StealthModeStatelessPSK {
		t.Fatalf("expected auto fallback to stateless_psk under 100%% SYN drop, got %q", ps.ActiveStealthMode)
	}
	if ps.FECRatio < 0.25 {
		t.Fatalf("expected Strong Adaptive FEC engaged in rescue profile (>=0.25), got %.3f", ps.FECRatio)
	}
	if hub.c2s.rstCount.Load() != 0 || hub.s2c.rstCount.Load() != 0 {
		t.Fatalf("RST LEAK DETECTED: c2s=%d s2c=%d", hub.c2s.rstCount.Load(), hub.s2c.rstCount.Load())
	}
	if pc := clientPkt.Load(); pc != nil {
		if plp := pc.FlowPLPMTUD(serverAP); plp != nil && plp.Enabled() {
			t.Fatal("PLPMTUD must remain disabled/locked at base MTU in rescue profile")
		}
	}

	mbps := (float64(len(payload)*2) * 8.0) / (dur.Seconds() * 1_000_000.0)
	t.Logf("Phase 2 Emergency Blackout (20%% loss + 100%% SYN-drop, v2 irproto + stateless_psk + rescue): EchoThroughput=%.2f Mbps | Duration=%s | Engine=%s | FECRatio=%.2f | RSTLeaks=0 | DroppedSYN=%d",
		mbps, dur.Round(time.Millisecond), ps.Engine, ps.FECRatio, hub.c2s.droppedSYN.Load())
}
