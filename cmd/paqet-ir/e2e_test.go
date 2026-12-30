//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"

	"paqet/internal/bpf"
	"paqet/internal/bridge"
	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/pool"
	"paqet/internal/status"
	"paqet/internal/stealth/canary"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
	"paqet/internal/stealth/wire"
)

// simLossyGROHub simulates an Ethernet/IP/TCP wire connecting one Kharej server
// RawTransport to multiple Iran client RawTransports with zero root privileges.
//
// Every packet in both directions is serialized with wire.EncodeEthernetSegment
// and decoded with wire.SegmentDecoder. In Data Mode (TLS AppData 0x17 records),
// the wire injects configurable packet loss (~2-3%) and Linux GRO coalescing
// (merging contiguous segments into one larger TCP segment with the first Seq).
type simLossyGROHub struct {
	serverAddr netip.AddrPort
	clientMAC  net.HardwareAddr
	serverMAC  net.HardwareAddr

	dropRate  float64
	enableGRO bool

	serverTransport *simGROServerTransport

	mu       sync.RWMutex
	clients  map[netip.AddrPort]*simGROClientTransport
	nextPort uint32

	encodedFrames  atomic.Uint64
	decodedFrames  atomic.Uint64
	droppedPackets atomic.Uint64
	groMerged      atomic.Uint64
	finCount       atomic.Uint64
	rstCount       atomic.Uint64
}

func newSimLossyGROHub(serverAddr netip.AddrPort, dropRate float64, enableGRO bool) *simLossyGROHub {
	h := &simLossyGROHub{
		serverAddr: serverAddr,
		clientMAC:  net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x01},
		serverMAC:  net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x02},
		dropRate:   dropRate,
		enableGRO:  enableGRO,
		clients:    make(map[netip.AddrPort]*simGROClientTransport),
		nextPort:   41000,
	}
	h.serverTransport = &simGROServerTransport{
		hub:     h,
		local:   serverAddr,
		rxCh:    make(chan tcpstate.Segment, 4096),
		closeCh: make(chan struct{}),
		pipe:    newLossyGROPipe(h, h.serverMAC, h.clientMAC, 7331),
	}
	return h
}

func (h *simLossyGROHub) ServerTransport() *simGROServerTransport {
	return h.serverTransport
}

func (h *simLossyGROHub) NewClientTransport(localIP netip.Addr, localPort uint16) *simGROClientTransport {
	if localPort == 0 {
		localPort = uint16(atomic.AddUint32(&h.nextPort, 1))
	}
	ap := netip.AddrPortFrom(localIP.Unmap(), localPort)
	ct := &simGROClientTransport{
		hub:     h,
		local:   ap,
		rxCh:    make(chan tcpstate.Segment, 4096),
		closeCh: make(chan struct{}),
		pipe:    newLossyGROPipe(h, h.clientMAC, h.serverMAC, int64(1337+localPort)),
	}
	h.mu.Lock()
	h.clients[ap] = ct
	h.mu.Unlock()
	return ct
}

type lossyGROPipe struct {
	hub    *simLossyGROHub
	srcMAC net.HardwareAddr
	dstMAC net.HardwareAddr

	mu      sync.Mutex
	rng     *mrand.Rand
	pending map[tcpstate.FlowKey]*tcpstate.Segment
	closed  bool
	wg      sync.WaitGroup
}

func newLossyGROPipe(hub *simLossyGROHub, srcMAC, dstMAC net.HardwareAddr, seed int64) *lossyGROPipe {
	return &lossyGROPipe{
		hub:     hub,
		srcMAC:  srcMAC,
		dstMAC:  dstMAC,
		rng:     mrand.New(mrand.NewSource(seed)),
		pending: make(map[tcpstate.FlowKey]*tcpstate.Segment),
	}
}

func (p *lossyGROPipe) transmit(seg tcpstate.Segment, deliver func(tcpstate.Segment)) error {
	if seg.Flags.FIN {
		p.hub.finCount.Add(1)
	}
	if seg.Flags.RST {
		p.hub.rstCount.Add(1)
	}

	// Exercise the real L2/L3/L4 Ethernet + IP + TCP codec on every packet.
	sbuf := gopacket.NewSerializeBuffer()
	frame, err := wire.EncodeEthernetSegment(sbuf, p.srcMAC, p.dstMAC, seg)
	if err != nil {
		return fmt.Errorf("sim wire encode: %w", err)
	}
	p.hub.encodedFrames.Add(1)

	decoded, err := wire.NewSegmentDecoder().Decode(frame)
	if err != nil {
		return fmt.Errorf("sim wire decode: %w", err)
	}
	p.hub.decodedFrames.Add(1)

	key := decoded.FlowKey()
	isAppData := len(decoded.Payload) >= 5 && decoded.Payload[0] == 0x17 && !decoded.Flags.SYN && !decoded.Flags.FIN && !decoded.Flags.RST

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return tcpstate.ErrClosed
	}

	// Simulate packet loss on Data Mode TLS AppData segments so KCP ARQ + FEC
	// actively recover real loss across the end-to-end stack.
	if p.hub.dropRate > 0 && isAppData && p.rng.Float64() < p.hub.dropRate {
		p.hub.droppedPackets.Add(1)
		flush := p.pending[key]
		delete(p.pending, key)
		p.mu.Unlock()
		if flush != nil {
			deliver(*flush)
		}
		return nil
	}

	// Simulate Linux GRO coalescing: combine two contiguous Data Mode segments
	// on the same flow into one larger TCP segment with the first segment's Seq.
	if p.hub.enableGRO && isAppData {
		if prev := p.pending[key]; prev != nil &&
			prev.Seq+uint32(len(prev.Payload)) == decoded.Seq &&
			len(prev.Payload)+len(decoded.Payload) <= 4200 {
			prev.Payload = append(prev.Payload, decoded.Payload...)
			prev.Ack = decoded.Ack
			prev.TSVal = decoded.TSVal
			prev.TSEcr = decoded.TSEcr
			merged := *prev
			delete(p.pending, key)
			p.hub.groMerged.Add(1)
			p.mu.Unlock()
			deliver(merged)
			return nil
		}

		flush := p.pending[key]
		cp := decoded.Clone()
		p.pending[key] = &cp
		p.wg.Add(1)
		p.mu.Unlock()

		if flush != nil {
			deliver(*flush)
		}

		// Flush tail segment quickly (1ms) if no immediate successor arrives.
		go func(k tcpstate.FlowKey, expectedSeq uint32) {
			defer p.wg.Done()
			time.Sleep(time.Millisecond)
			p.mu.Lock()
			var due *tcpstate.Segment
			if cur := p.pending[k]; cur != nil && cur.Seq == expectedSeq {
				due = cur
				delete(p.pending, k)
			}
			closed := p.closed
			p.mu.Unlock()
			if due != nil && !closed {
				deliver(*due)
			}
		}(key, cp.Seq)
		return nil
	}

	flush := p.pending[key]
	delete(p.pending, key)
	p.mu.Unlock()

	if flush != nil {
		deliver(*flush)
	}
	deliver(decoded)
	return nil
}

func (p *lossyGROPipe) close() {
	p.mu.Lock()
	p.closed = true
	p.pending = make(map[tcpstate.FlowKey]*tcpstate.Segment)
	p.mu.Unlock()
	p.wg.Wait()
}

type simGROServerTransport struct {
	hub       *simLossyGROHub
	local     netip.AddrPort
	rxCh      chan tcpstate.Segment
	pipe      *lossyGROPipe
	closed    atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
}

func (s *simGROServerTransport) LocalAddr() netip.AddrPort { return s.local }

func (s *simGROServerTransport) Send(seg tcpstate.Segment) error {
	if s.closed.Load() {
		return tcpstate.ErrClosed
	}
	return s.pipe.transmit(seg, func(rx tcpstate.Segment) {
		s.hub.mu.RLock()
		ct := s.hub.clients[rx.Local]
		s.hub.mu.RUnlock()
		if ct == nil || ct.closed.Load() {
			return
		}
		select {
		case ct.rxCh <- rx:
		default:
		}
	})
}

func (s *simGROServerTransport) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-s.rxCh:
		return seg, nil
	case <-s.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (s *simGROServerTransport) Close() error {
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		close(s.closeCh)
		s.pipe.close()
	})
	return nil
}

type simGROClientTransport struct {
	hub       *simLossyGROHub
	local     netip.AddrPort
	rxCh      chan tcpstate.Segment
	pipe      *lossyGROPipe
	closed    atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
}

func (c *simGROClientTransport) LocalAddr() netip.AddrPort { return c.local }

func (c *simGROClientTransport) Send(seg tcpstate.Segment) error {
	if c.closed.Load() {
		return tcpstate.ErrClosed
	}
	return c.pipe.transmit(seg, func(rx tcpstate.Segment) {
		if c.hub.serverTransport.closed.Load() {
			return
		}
		select {
		case c.hub.serverTransport.rxCh <- rx:
		default:
		}
	})
}

func (c *simGROClientTransport) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-c.rxCh:
		return seg, nil
	case <-c.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (c *simGROClientTransport) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() {
		close(c.closeCh)
		c.pipe.close()
		c.hub.mu.Lock()
		if cur := c.hub.clients[c.local]; cur == c {
			delete(c.hub.clients, c.local)
		}
		c.hub.mu.Unlock()
	})
	return nil
}

func generateE2ETestCert(t *testing.T, sni string) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(20261226),
		Subject:               pkix.Name{CommonName: sni},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{sni},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load x509 key pair: %v", err)
	}
	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(certPEM)
	return cert, certPool
}

func TestE2E_FullStackLoopbackToLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Generate ephemeral TLS 1.3 credentials and 32-byte PSK.
	const testSNI = "edge.e2e.example.com"
	cert, rootCAs := generateE2ETestCert(t, testSNI)
	psk := make([]byte, irconfig.PSKByteLength)
	if _, err := rand.Read(psk); err != nil {
		t.Fatalf("rand psk: %v", err)
	}
	pskHex := hex.EncodeToString(psk)

	// 2. Start local Kharej backends:
	//    (a) TCP half-close backend: reads until EOF (client CloseWrite), then writes 192 KiB trailing response.
	const (
		reqSize  = 64 * 1024
		respSize = 192 * 1024
	)
	expectedReq := make([]byte, reqSize)
	expectedResp := make([]byte, respSize)
	for i := range expectedReq {
		expectedReq[i] = byte((i*31 + 7) & 0xff)
	}
	for i := range expectedResp {
		expectedResp[i] = byte((i*17 + 53) & 0xff)
	}
	expectedReqHash := sha256.Sum256(expectedReq)
	expectedRespHash := sha256.Sum256(expectedResp)

	tcpBackendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp backend: %v", err)
	}
	defer tcpBackendLn.Close()
	tcpBackendAddr := tcpBackendLn.Addr().String()

	tcpBackendErrCh := make(chan error, 4)
	go func() {
		for {
			conn, err := tcpBackendLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				got, err := io.ReadAll(c)
				if err != nil {
					tcpBackendErrCh <- fmt.Errorf("tcp backend ReadAll: %w", err)
					return
				}
				if len(got) != len(expectedReq) || sha256.Sum256(got) != expectedReqHash {
					tcpBackendErrCh <- fmt.Errorf("tcp backend request mismatch: got %d bytes", len(got))
					return
				}
				if _, err := c.Write(expectedResp); err != nil {
					tcpBackendErrCh <- fmt.Errorf("tcp backend write trailing resp: %w", err)
					return
				}
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				tcpBackendErrCh <- nil
			}(conn)
		}
	}()

	//    (b) UDP echo backend: echoes "echo:" + payload for each datagram.
	udpBackendPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp backend: %v", err)
	}
	defer udpBackendPC.Close()
	udpBackendAddr := udpBackendPC.LocalAddr().String()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpBackendPC.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := make([]byte, 5+n)
			copy(reply[:5], "echo:")
			copy(reply[5:], buf[:n])
			_, _ = udpBackendPC.WriteTo(reply, addr)
		}
	}()

	//    (c) Forbidden loopback TCP backend (NOT in Kharej AllowedTargets).
	forbiddenLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen forbidden backend: %v", err)
	}
	defer forbiddenLn.Close()
	forbiddenAddr := forbiddenLn.Addr().String()

	var forbiddenAccepted atomic.Int64
	go func() {
		for {
			c, err := forbiddenLn.Accept()
			if err != nil {
				return
			}
			forbiddenAccepted.Add(1)
			_ = c.Close()
		}
	}()

	// 3. Build Iran and Kharej configs using the "gaming" profile (FEC 4+1, interval 10ms, ack_nodelay=true).
	const (
		peerIPv4   = "203.0.113.20"
		peerIPv6   = "2001:db8:2::20"
		tunnelPort = uint16(443)
		rotCIDR    = "2001:db8:abcd:1234::/64"
	)

	iranCfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "e2e-iran",
		Network: irconfig.NetworkConfig{
			Interface:        irconfig.AutoValue,
			Mode:             irconfig.ModeIPv6,
			PreferIPv6:       irconfig.BoolPtr(true),
			PeerIPv4:         peerIPv4,
			PeerIPv6:         peerIPv6,
			TunnelPort:       tunnelPort,
			IPv6RotationCIDR: rotCIDR,
			MTUIPv4:          1320,
			MTUIPv6:          1200,
			Failover: irconfig.FailoverConfig{
				ProbeInterval:   irconfig.D(5 * time.Second),
				DownThreshold:   3,
				RecoverCooldown: irconfig.D(60 * time.Second),
			},
		},
		Stealth: irconfig.StealthConfig{
			Mode:              irconfig.StealthModeTLS13Real,
			SNI:               testSNI,
			UTLSFingerprint:   "chrome",
			PSK:               pskHex,
			ReplayWindowSec:   60,
			InitialPadPackets: irconfig.IntPtr(6),
			PadMinBytes:       24,
			PadMaxBytes:       96,
			Idle: irconfig.IdleConfig{
				ZeroChatter:  irconfig.BoolPtr(true),
				IdleCloseMin: irconfig.D(90 * time.Second),
				IdleCloseMax: irconfig.D(240 * time.Second),
				KeepaliveMin: irconfig.D(15 * time.Second),
				KeepaliveMax: irconfig.D(45 * time.Second),
			},
			RSTCanary: irconfig.BoolPtr(true),
		},
		Pool: irconfig.PoolConfig{
			Sessions:          2,
			RotateMinDuration: irconfig.D(20 * time.Minute),
			RotateMaxDuration: irconfig.D(45 * time.Minute),
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileGaming,
		},
		Forwards: []irconfig.ForwardConfig{
			{
				Name:     "tcp-halfclose",
				Protocol: irconfig.ProtoTCP,
				Listen:   "127.0.0.1:0",
				Target:   tcpBackendAddr,
			},
			{
				Name:     "udp-gaming",
				Protocol: irconfig.ProtoUDP,
				Listen:   "127.0.0.1:0",
				Target:   udpBackendAddr,
			},
			{
				Name:     "tcp-forbidden",
				Protocol: irconfig.ProtoTCP,
				Listen:   "127.0.0.1:0",
				Target:   forbiddenAddr,
			},
		},
		Status: irconfig.StatusConfig{
			Enabled: true,
			Listen:  "127.0.0.1:0",
		},
	}

	kharejCfg := *iranCfg
	kharejCfg.Role = irconfig.RoleKharej
	kharejCfg.Instance = "e2e-kharej"
	kharejCfg.Forwards = nil
	kharejCfg.AllowedTargets = []string{tcpBackendAddr, udpBackendAddr}

	// 4. Wire the simulated lossy (~2.5%) + GRO-coalescing Ethernet/IP/TCP wire hub.
	srvAddr6 := netip.MustParseAddrPort(fmt.Sprintf("[%s]:%d", peerIPv6, tunnelPort))
	hub := newSimLossyGROHub(srvAddr6, 0.025, true)

	hsOpts := tcpstate.HandshakeConnOptions{
		InitialRTO: 40 * time.Millisecond,
		MaxRTO:     200 * time.Millisecond,
		DelayedAck: 10 * time.Millisecond,
	}

	// 5. Start Kharej StealthPacketConn + ServerRunner (kcp.ServeConn(BlockCrypt=nil) + smux.Server).
	serverPktConn, err := wire.NewServerStealthPacketConn(hub.ServerTransport(), wire.ServerConnOptions{
		IfaceMTU: 1500,
		TLS: tls13.ServerOptions{
			PSK:          psk,
			ReplayWindow: 60 * time.Second,
			ReplayCache:  tls13.NewReplayCache(256),
			GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return &cert, nil
			},
		},
		HandshakeOpts:     hsOpts,
		InitialPadPackets: kharejCfg.Stealth.InitialPadPacketsCount(),
		PadMinBytes:       kharejCfg.Stealth.PadMinBytes,
		PadMaxBytes:       kharejCfg.Stealth.PadMaxBytes,
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}

	srvRunner, err := pool.NewServerRunner(&kharejCfg, serverPktConn, pool.ServerOptions{
		IfaceMTU:            1500,
		HalfCloseTimeout:    5 * time.Second,
		UDPIdleTimeout:      10 * time.Second,
		SessionReapInterval: 100 * time.Millisecond,
	})
	if err != nil {
		_ = serverPktConn.Close()
		t.Fatalf("NewServerRunner: %v", err)
	}
	if err := srvRunner.Start(ctx); err != nil {
		_ = srvRunner.Close()
		t.Fatalf("srvRunner.Start: %v", err)
	}

	// 6. Start Iran PoolManager backed by in-memory StealthPacketConn dialer over the lossy/GRO wire.
	dialer := pool.SessionDialerFunc(func(dCtx context.Context, req pool.DialRequest) (*pool.StealthSession, error) {
		localIP := req.LocalIP
		if !localIP.IsValid() {
			localIP = netip.MustParseAddr("2001:db8:abcd:1234::10")
		}
		ct := hub.NewClientTransport(localIP, req.LocalPort)
		pktConn, err := wire.DialStealthPacketConn(dCtx, ct, wire.ClientConnOptions{
			RemoteAddr: req.RemoteAddr,
			IfaceMTU:   1500,
			TLS: tls13.ClientOptions{
				SNI:         testSNI,
				Fingerprint: iranCfg.Stealth.UTLSFingerprint,
				PSK:         psk,
				RootCAs:     rootCAs,
			},
			HandshakeOpts:     hsOpts,
			InitialPadPackets: iranCfg.Stealth.InitialPadPacketsCount(),
			PadMinBytes:       iranCfg.Stealth.PadMinBytes,
			PadMaxBytes:       iranCfg.Stealth.PadMaxBytes,
		})
		if err != nil {
			_ = ct.Close()
			return nil, err
		}
		sess, err := pool.NewClientSession(pktConn, pool.ClientSessionOptions{
			ID:         req.SessionID,
			Family:     req.Family,
			RemoteAddr: req.RemoteAddr,
			IfaceMTU:   1500,
			Config:     iranCfg,
		})
		if err != nil {
			_ = pktConn.Close()
			return nil, err
		}
		return sess, nil
	})

	poolMgr, err := pool.NewPoolManager(iranCfg, pool.PoolManagerOptions{
		Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	if err := poolMgr.Start(ctx); err != nil {
		t.Fatalf("poolMgr.Start: %v", err)
	}

	// 7. Start Iran local loopback bridge.
	br, err := bridge.New(iranCfg.Forwards, poolMgr, bridge.Options{
		HalfCloseTimeout:  5 * time.Second,
		UDPIdleTimeout:    10 * time.Second,
		OpenStreamTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("bridge.New: %v", err)
	}
	if err := br.Start(ctx); err != nil {
		t.Fatalf("br.Start: %v", err)
	}
	boundAddrs := br.BoundAddrs()

	// 8. Wire live status.Server on 127.0.0.1:0 with split-NIC LinkSnapshot + real canary.Monitor.
	canaryTripCtx, canaryTripCancel := context.WithCancel(context.Background())
	defer canaryTripCancel()

	tracker := newCanaryTracker(func(_ canary.LeakEvent) {
		canaryTripCancel()
	})
	canaryMon := canary.NewMonitor(canary.ConfigFromIRConfig(iranCfg), tracker.HandleLeak)
	tracker.AddMonitor(canaryMon)

	mockSnap := netdisc.LinkSnapshot{
		InterfaceName: "eth0",
		LocalMAC:      net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01},
		IPv4: &netdisc.FamilyInfo{
			InterfaceName: "eth0",
			LocalIP:       netip.MustParseAddr("198.51.100.10"),
			GatewayIP:     netip.MustParseAddr("198.51.100.1"),
			GatewayMAC:    net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xfe},
		},
		IPv6: &netdisc.FamilyInfo{
			InterfaceName: "eth1",
			LocalIP:       netip.MustParseAddr("2001:db8:abcd:1234::10"),
			GatewayIP:     netip.MustParseAddr("fe80::1"),
			GatewayMAC:    net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xff},
		},
	}

	provider := buildSnapshotProvider(
		iranCfg,
		func() (netdisc.LinkSnapshot, bool) { return mockSnap, true },
		func() *pool.PoolStats {
			st := poolMgr.Stats()
			return &st
		},
		nil,
		tracker,
	)

	statusSrv, err := status.NewServer("127.0.0.1:0", provider)
	if err != nil {
		t.Fatalf("status.NewServer: %v", err)
	}
	if err := statusSrv.Start(); err != nil {
		t.Fatalf("statusSrv.Start: %v", err)
	}

	// Ensure strict production shutdown ordering when test finishes.
	t.Cleanup(func() {
		_ = br.Close()
		_ = poolMgr.Close()
		_ = srvRunner.Close()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = statusSrv.Shutdown(shutCtx)
		shutCancel()
		_ = tracker.CloseAll()
	})

	// =========================================================================
	// (a) TCP forwarding + CloseWrite half-close preservation over lossy/GRO wire
	// =========================================================================
	t.Run("TCP_HalfClose_Preservation", func(t *testing.T) {
		rawConn, err := net.DialTimeout("tcp", boundAddrs["tcp-halfclose"], 5*time.Second)
		if err != nil {
			t.Fatalf("dial tcp bridge: %v", err)
		}
		tcpConn, ok := rawConn.(*net.TCPConn)
		if !ok {
			_ = rawConn.Close()
			t.Fatalf("expected *net.TCPConn, got %T", rawConn)
		}
		defer tcpConn.Close()

		_ = tcpConn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := tcpConn.Write(expectedReq); err != nil {
			t.Fatalf("write request: %v", err)
		}
		if err := tcpConn.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}

		gotResp, err := io.ReadAll(tcpConn)
		if err != nil {
			t.Fatalf("read trailing response after CloseWrite: %v", err)
		}
		if len(gotResp) != len(expectedResp) {
			t.Fatalf("trailing response truncated: got %d bytes, want %d bytes", len(gotResp), len(expectedResp))
		}
		if sha256.Sum256(gotResp) != expectedRespHash {
			t.Fatalf("trailing response payload checksum mismatch")
		}

		select {
		case err := <-tcpBackendErrCh:
			if err != nil {
				t.Fatalf("kharej tcp backend error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for kharej tcp backend completion")
		}

		if hub.encodedFrames.Load() == 0 || hub.decodedFrames.Load() == 0 {
			t.Fatalf("expected wire codec activity, got encoded=%d decoded=%d",
				hub.encodedFrames.Load(), hub.decodedFrames.Load())
		}
		if hub.groMerged.Load() == 0 {
			t.Fatalf("expected GRO coalescing to trigger during multi-KB transfer, got groMerged=0")
		}
		if hub.droppedPackets.Load() == 0 {
			t.Fatalf("expected simulated packet loss (>0) to occur during multi-KB transfer, got dropped=0")
		}
		if hub.rstCount.Load() != 0 {
			t.Fatalf("expected 0 TCP RSTs on wire, got %d", hub.rstCount.Load())
		}
	})

	// =========================================================================
	// (b) UDP forwarding (gaming profile) bidirectional datagram integrity
	// =========================================================================
	t.Run("UDP_Forwarding_GamingProfile", func(t *testing.T) {
		udpConn, err := net.DialTimeout("udp", boundAddrs["udp-gaming"], 5*time.Second)
		if err != nil {
			t.Fatalf("dial udp bridge: %v", err)
		}
		defer udpConn.Close()

		sizes := []int{1, 16, 64, 256, 512, 1024, 1350, 2048, 4096}
		readBuf := make([]byte, 8192)

		for i := 0; i < 18; i++ {
			sz := sizes[i%len(sizes)]
			payload := make([]byte, sz)
			for j := range payload {
				payload[j] = byte((i*29 + j*13 + 3) & 0xff)
			}
			want := append([]byte("echo:"), payload...)

			var got []byte
			for attempt := 0; attempt < 5; attempt++ {
				_ = udpConn.SetDeadline(time.Now().Add(400 * time.Millisecond))
				if _, err := udpConn.Write(payload); err != nil {
					t.Fatalf("udp write #%d (%d B): %v", i, sz, err)
				}
				n, err := udpConn.Read(readBuf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						// Expected occasionally on a 2.5% lossy wire under unreliable datagram bypass.
						continue
					}
					t.Fatalf("udp read #%d (%d B): %v", i, sz, err)
				}
				got = append([]byte(nil), readBuf[:n]...)
				break
			}
			if got == nil {
				t.Fatalf("udp read #%d (%d B): timed out after retries", i, sz)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("udp datagram #%d (%d B) mismatch: got %d bytes, want %d bytes", i, sz, len(got), len(want))
			}
		}
		if ps := poolMgr.Stats(); ps.UDPBypassPackets == 0 {
			t.Fatalf("expected unreliable UDP bypass packets > 0, got 0")
		}
	})

	// =========================================================================
	// (c) Kharej fail-closed allowlist rejection (loopback port + public IP)
	// =========================================================================
	t.Run("Kharej_Allowlist_Rejection", func(t *testing.T) {
		before := srvRunner.Stats().RejectedTargets

		// 1. Non-allowlisted loopback port via local bridge forward.
		conn1, err := net.DialTimeout("tcp", boundAddrs["tcp-forbidden"], 5*time.Second)
		if err != nil {
			t.Fatalf("dial forbidden bridge: %v", err)
		}
		_ = conn1.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn1.Write([]byte("probe-disallowed-loopback"))
		buf := make([]byte, 64)
		n, readErr := conn1.Read(buf)
		_ = conn1.Close()
		if n != 0 || readErr == nil {
			t.Fatalf("expected forbidden loopback target to be closed cleanly, got n=%d err=%v", n, readErr)
		}

		// 2. Public IP target directly over the encrypted tunnel.
		stream2, err := poolMgr.OpenStream(ctx, irconfig.ProtoTCP, "1.1.1.1:443")
		if err != nil {
			t.Fatalf("OpenStream for public IP rejection test: %v", err)
		}
		_ = stream2.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = stream2.Write([]byte("probe-public-ip"))
		n2, readErr2 := stream2.Read(buf)
		_ = stream2.Close()
		if n2 != 0 || readErr2 == nil {
			t.Fatalf("expected public IP target to be rejected cleanly, got n=%d err=%v", n2, readErr2)
		}

		// 3. Disallowed UDP loopback port directly over the encrypted tunnel.
		stream3, err := poolMgr.OpenStream(ctx, irconfig.ProtoUDP, forbiddenAddr)
		if err != nil {
			t.Fatalf("OpenStream UDP for forbidden port rejection test: %v", err)
		}
		_ = stream3.SetDeadline(time.Now().Add(5 * time.Second))
		n3, readErr3 := stream3.Read(buf)
		_ = stream3.Close()
		if n3 != 0 || readErr3 == nil {
			t.Fatalf("expected forbidden UDP target to be rejected cleanly, got n=%d err=%v", n3, readErr3)
		}

		deadline := time.Now().Add(3 * time.Second)
		for srvRunner.Stats().RejectedTargets < before+3 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		after := srvRunner.Stats().RejectedTargets
		if after < before+3 {
			t.Fatalf("expected RejectedTargets to increment by >= 3: before=%d after=%d", before, after)
		}
		if got := forbiddenAccepted.Load(); got != 0 {
			t.Fatalf("forbidden backend was dialed despite allowlist: accepted=%d", got)
		}
	})

	// =========================================================================
	// (d) Live /status & /healthz HTTP check + 503 fail-closed canary trip
	// =========================================================================
	t.Run("Live_Status_And_Healthz_Plus_Canary_Trip", func(t *testing.T) {
		httpClient := &http.Client{Timeout: 5 * time.Second}
		baseURL := "http://" + statusSrv.Addr()

		// 1. Healthy GET /healthz -> 200 OK
		resp, err := httpClient.Get(baseURL + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz: %v", err)
		}
		var health status.HealthResponse
		if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode /healthz: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !health.OK || !health.RSTCanaryOK {
			t.Fatalf("unexpected healthy /healthz: code=%d body=%+v", resp.StatusCode, health)
		}

		// 2. Live GET /status -> verify all required telemetry fields & traffic counters > 0
		resp, err = httpClient.Get(baseURL + "/status")
		if err != nil {
			t.Fatalf("GET /status: %v", err)
		}
		var snap status.Snapshot
		if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode /status: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unexpected /status code: %d", resp.StatusCode)
		}
		if snap.Instance != "e2e-iran" || snap.Role != irconfig.RoleIran || snap.Profile != irconfig.ProfileGaming {
			t.Fatalf("unexpected identity fields: %+v", snap)
		}
		if snap.ActiveFamily != pool.FamilyIPv6 {
			t.Fatalf("expected active_family=%q, got %q", pool.FamilyIPv6, snap.ActiveFamily)
		}
		if !snap.RSTCanaryOK || snap.RSTLeaks != 0 || snap.Degraded {
			t.Fatalf("expected healthy canary status, got ok=%v leaks=%d degraded=%v",
				snap.RSTCanaryOK, snap.RSTLeaks, snap.Degraded)
		}
		if snap.LinkSnapshot == nil || snap.LinkSnapshot.IPv4 == nil || snap.LinkSnapshot.IPv6 == nil {
			t.Fatalf("expected populated split-NIC link_snapshot, got %+v", snap.LinkSnapshot)
		}
		if snap.LinkSnapshot.IPv4.InterfaceName != "eth0" || snap.LinkSnapshot.IPv6.InterfaceName != "eth1" {
			t.Fatalf("unexpected split-NIC interfaces in link_snapshot: v4=%q v6=%q",
				snap.LinkSnapshot.IPv4.InterfaceName, snap.LinkSnapshot.IPv6.InterfaceName)
		}
		if len(snap.Sessions) == 0 {
			t.Fatalf("expected non-empty sessions in /status, got 0")
		}
		var totalTx, totalRx uint64
		for _, s := range snap.Sessions {
			totalTx += s.BytesTx
			totalRx += s.BytesRx
		}
		if totalTx == 0 || totalRx == 0 {
			t.Fatalf("expected non-zero session traffic in /status, got bytes_tx=%d bytes_rx=%d sessions=%+v",
				totalTx, totalRx, snap.Sessions)
		}

		// 3. Trip the live RST-leak canary with a real encoded outbound kernel TCP RST frame!
		rstSeg := tcpstate.Segment{
			Local:  netip.MustParseAddrPort("[2001:db8:abcd:1234::10]:55123"),
			Remote: srvAddr6,
			Seq:    987654,
			Flags:  tcpstate.TCPFlags{RST: true},
		}
		rstFrame, err := wire.EncodeEthernetSegment(
			gopacket.NewSerializeBuffer(),
			net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01},
			net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xff},
			rstSeg,
		)
		if err != nil {
			t.Fatalf("encode synthetic kernel RST frame: %v", err)
		}
		if !canaryMon.ProcessPacket(rstFrame) {
			t.Fatalf("expected canary monitor to classify synthetic kernel RST as leak")
		}

		// Verify fail-closed context cancellation fired.
		select {
		case <-canaryTripCtx.Done():
		case <-time.After(2 * time.Second):
			t.Fatalf("expected fail-closed canary cancellation context to fire")
		}

		// Verify GET /healthz now reports 503 Service Unavailable.
		resp, err = httpClient.Get(baseURL + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz after canary trip: %v", err)
		}
		var unhealthy status.HealthResponse
		if err := json.NewDecoder(resp.Body).Decode(&unhealthy); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode unhealthy /healthz: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 Service Unavailable after canary trip, got %d (body=%+v)", resp.StatusCode, unhealthy)
		}
		if unhealthy.OK || unhealthy.RSTCanaryOK || !unhealthy.Degraded || !strings.Contains(unhealthy.Reason, "RST-LEAK CANARY TRIGGERED") {
			t.Fatalf("unexpected unhealthy /healthz payload: %+v", unhealthy)
		}

		// Verify GET /status also reflects canary failure.
		resp, err = httpClient.Get(baseURL + "/status")
		if err != nil {
			t.Fatalf("GET /status after canary trip: %v", err)
		}
		var degradedSnap status.Snapshot
		if err := json.NewDecoder(resp.Body).Decode(&degradedSnap); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode degraded /status: %v", err)
		}
		_ = resp.Body.Close()
		if degradedSnap.RSTCanaryOK || degradedSnap.RSTLeaks == 0 || !degradedSnap.Degraded {
			t.Fatalf("expected degraded /status after canary trip, got %+v", degradedSnap)
		}
	})

	// Verify graceful shutdown emits Shadow TCP FINs and 0 RSTs.
	_ = br.Close()
	_ = poolMgr.Close()
	_ = srvRunner.Close()
	if hub.finCount.Load() == 0 {
		t.Fatalf("expected graceful Shadow TCP FINs on shutdown, got 0")
	}
	if hub.rstCount.Load() != 0 {
		t.Fatalf("expected 0 TCP RSTs across entire E2E lifecycle, got %d", hub.rstCount.Load())
	}
}

func TestVersionCommand(t *testing.T) {
	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"version"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	got := out.String()
	wantParts := []string{
		"paqet-ir",
		Version,
		GitTag,
		GitCommit,
		BuildTime,
		GoVersion,
		runtime.GOOS + "/" + runtime.GOARCH,
	}
	for _, part := range wantParts {
		if !strings.Contains(got, part) {
			t.Errorf("version output missing %q:\n%s", part, got)
		}
	}
}

func TestResolveCanaryTargets_SplitNICAndSingleNIC(t *testing.T) {
	cfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "test-dual",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeDual,
			PeerIPv4:   "203.0.113.20",
			PeerIPv6:   "2001:db8:2::20",
			TunnelPort: 443,
		},
	}

	// Split-NIC dual-stack host (eth0 for IPv4, eth1 for IPv6) -> 2 distinct canary monitors.
	splitSnap := netdisc.LinkSnapshot{
		InterfaceName: "eth0",
		IPv4:          &netdisc.FamilyInfo{InterfaceName: "eth0"},
		IPv6:          &netdisc.FamilyInfo{InterfaceName: "eth1"},
	}
	splitTargets := resolveCanaryTargets(cfg, splitSnap)
	if len(splitTargets) != 2 {
		t.Fatalf("expected 2 canary targets for split-NIC host, got %d: %+v", len(splitTargets), splitTargets)
	}
	if splitTargets[0].Interface != "eth0" || splitTargets[0].FilterOpts.PeerIPv4 != "203.0.113.20" || splitTargets[0].FilterOpts.PeerIPv6 != "" {
		t.Fatalf("unexpected v4 split target: %+v", splitTargets[0])
	}
	if splitTargets[1].Interface != "eth1" || splitTargets[1].FilterOpts.PeerIPv6 != "2001:db8:2::20" || splitTargets[1].FilterOpts.PeerIPv4 != "" {
		t.Fatalf("unexpected v6 split target: %+v", splitTargets[1])
	}
	for _, tgt := range splitTargets {
		if _, err := bpf.BuildCanaryFilter(tgt.FilterOpts); err != nil {
			t.Fatalf("BuildCanaryFilter(%+v) failed: %v", tgt, err)
		}
	}

	// Single-NIC dual-stack host -> 1 canary monitor covering both IPv4 & IPv6.
	singleSnap := netdisc.LinkSnapshot{
		InterfaceName: "ens3",
		IPv4:          &netdisc.FamilyInfo{InterfaceName: "ens3"},
		IPv6:          &netdisc.FamilyInfo{InterfaceName: "ens3"},
	}
	singleTargets := resolveCanaryTargets(cfg, singleSnap)
	if len(singleTargets) != 1 {
		t.Fatalf("expected 1 canary target for single-NIC host, got %d: %+v", len(singleTargets), singleTargets)
	}
	if singleTargets[0].Interface != "ens3" || singleTargets[0].FilterOpts.PeerIPv4 == "" || singleTargets[0].FilterOpts.PeerIPv6 == "" {
		t.Fatalf("unexpected single-NIC target: %+v", singleTargets[0])
	}
	if _, err := bpf.BuildCanaryFilter(singleTargets[0].FilterOpts); err != nil {
		t.Fatalf("BuildCanaryFilter single-NIC failed: %v", err)
	}
}
