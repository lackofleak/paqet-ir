package pool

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
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
	"paqet/internal/stealth/wire"
)

// simWireHub connects one Kharej server RawTransport to any number of dynamically
// dialed Iran client RawTransports (supporting both IPv4 and IPv6 /64 rotation)
// with zero root privileges while counting every segment, FIN, and RST.
type simWireHub struct {
	serverAddr4 netip.AddrPort
	serverAddr6 netip.AddrPort

	serverTransport *simHubServerTransport

	mu          sync.RWMutex
	clients     map[netip.AddrPort]*simHubClientTransport
	nextPort    uint32
	totalClient atomic.Uint64
	totalServer atomic.Uint64
	clientFINs  atomic.Uint64
	serverFINs  atomic.Uint64
	rstCount    atomic.Uint64
}

func newSimWireHub(serverAddr4, serverAddr6 netip.AddrPort) *simWireHub {
	h := &simWireHub{
		serverAddr4: serverAddr4,
		serverAddr6: serverAddr6,
		clients:     make(map[netip.AddrPort]*simHubClientTransport),
		nextPort:    40000,
	}
	primary := serverAddr6
	if !primary.IsValid() {
		primary = serverAddr4
	}
	h.serverTransport = &simHubServerTransport{
		hub:     h,
		local:   primary,
		rxCh:    make(chan tcpstate.Segment, 4096),
		closeCh: make(chan struct{}),
	}
	return h
}

func (h *simWireHub) NewClientTransport(localIP netip.Addr, localPort uint16) *simHubClientTransport {
	if localPort == 0 {
		localPort = uint16(atomic.AddUint32(&h.nextPort, 1))
	}
	ap := netip.AddrPortFrom(localIP.Unmap(), localPort)
	ct := &simHubClientTransport{
		hub:     h,
		local:   ap,
		rxCh:    make(chan tcpstate.Segment, 4096),
		closeCh: make(chan struct{}),
	}
	h.mu.Lock()
	h.clients[ap] = ct
	h.mu.Unlock()
	return ct
}

func (h *simWireHub) TotalPackets() uint64 {
	return h.totalClient.Load() + h.totalServer.Load()
}

type simHubServerTransport struct {
	hub       *simWireHub
	local     netip.AddrPort
	rxCh      chan tcpstate.Segment
	closed    atomic.Bool
	blackhole atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
}

func (s *simHubServerTransport) LocalAddr() netip.AddrPort { return s.local }

func (s *simHubServerTransport) Send(seg tcpstate.Segment) error {
	if s.closed.Load() {
		return tcpstate.ErrClosed
	}
	s.hub.totalServer.Add(1)
	if seg.Flags.FIN {
		s.hub.serverFINs.Add(1)
	}
	if seg.Flags.RST {
		s.hub.rstCount.Add(1)
	}

	s.hub.mu.RLock()
	ct := s.hub.clients[seg.Remote]
	s.hub.mu.RUnlock()
	if ct == nil || ct.closed.Load() || ct.blackhole.Load() {
		return nil
	}

	// Flip perspective for receiver: Local=dst, Remote=src.
	rx := seg.Clone()
	rx.Local, rx.Remote = seg.Remote, seg.Local
	select {
	case ct.rxCh <- rx:
	default:
	}
	return nil
}

func (s *simHubServerTransport) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-s.rxCh:
		return seg, nil
	case <-s.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (s *simHubServerTransport) Close() error {
	s.closed.Store(true)
	s.closeOnce.Do(func() { close(s.closeCh) })
	return nil
}

type simHubClientTransport struct {
	hub       *simWireHub
	local     netip.AddrPort
	rxCh      chan tcpstate.Segment
	closed    atomic.Bool
	blackhole atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
	finSent   atomic.Uint64
}

func (c *simHubClientTransport) LocalAddr() netip.AddrPort { return c.local }

func (c *simHubClientTransport) Send(seg tcpstate.Segment) error {
	if c.closed.Load() {
		return tcpstate.ErrClosed
	}
	if c.blackhole.Load() {
		c.hub.totalClient.Add(1)
		return nil
	}
	c.hub.totalClient.Add(1)
	if seg.Flags.FIN {
		c.finSent.Add(1)
		c.hub.clientFINs.Add(1)
	}
	if seg.Flags.RST {
		c.hub.rstCount.Add(1)
	}

	if c.hub.serverTransport.closed.Load() {
		return nil
	}
	rx := seg.Clone()
	rx.Local, rx.Remote = seg.Remote, seg.Local
	select {
	case c.hub.serverTransport.rxCh <- rx:
	default:
	}
	return nil
}

func (c *simHubClientTransport) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-c.rxCh:
		return seg, nil
	case <-c.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (c *simHubClientTransport) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() { close(c.closeCh) })
	c.hub.mu.Lock()
	if cur := c.hub.clients[c.local]; cur == c {
		delete(c.hub.clients, c.local)
	}
	c.hub.mu.Unlock()
	return nil
}

func generatePoolTestCert(t *testing.T, sni string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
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
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return cert, pool
}

func newTestPairConfigs(t *testing.T, sni string, psk []byte) (*irconfig.Config, *irconfig.Config) {
	t.Helper()
	pskHex := hex.EncodeToString(psk)

	iranCfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "test-iran",
		Network: irconfig.NetworkConfig{
			Mode:             irconfig.ModeIPv6,
			PreferIPv6:       irconfig.BoolPtr(true),
			PeerIPv4:         "203.0.113.20",
			PeerIPv6:         "2001:db8:2::20",
			TunnelPort:       443,
			IPv6RotationCIDR: "2001:db8:abcd:1234::/64",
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
			SNI:               sni,
			UTLSFingerprint:   "chrome",
			PSK:               pskHex,
			ReplayWindowSec:   60,
			InitialPadPackets: irconfig.IntPtr(4),
			PadMinBytes:       16,
			PadMaxBytes:       64,
			Idle: irconfig.IdleConfig{
				ZeroChatter:  irconfig.BoolPtr(true),
				IdleCloseMin: irconfig.D(90 * time.Second),
				IdleCloseMax: irconfig.D(240 * time.Second),
				KeepaliveMin: irconfig.D(15 * time.Second),
				KeepaliveMax: irconfig.D(45 * time.Second),
			},
		},
		Pool: irconfig.PoolConfig{
			Sessions:          1,
			RotateMinDuration: irconfig.D(20 * time.Minute),
			RotateMaxDuration: irconfig.D(45 * time.Minute),
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileGaming,
		},
	}

	kharejCfg := *iranCfg
	kharejCfg.Role = irconfig.RoleKharej
	kharejCfg.Instance = "test-kharej"
	return iranCfg, &kharejCfg
}

type dialRecord struct {
	req       DialRequest
	localAddr netip.AddrPort
	transport *simHubClientTransport
	sess      *StealthSession
}

func startTestServerAndDialer(
	t *testing.T,
	iranCfg, kharejCfg *irconfig.Config,
	serverOpts ServerOptions,
) (*simWireHub, *ServerRunner, SessionDialer, *[]dialRecord, *sync.Mutex) {
	t.Helper()

	sni := iranCfg.Stealth.SNI
	cert, rootPool := generatePoolTestCert(t, sni)
	psk, err := iranCfg.Stealth.DecodePSK()
	if err != nil {
		t.Fatal(err)
	}

	srv4 := netip.MustParseAddrPort("203.0.113.20:443")
	srv6 := netip.MustParseAddrPort("[2001:db8:2::20]:443")
	hub := newSimWireHub(srv4, srv6)

	hsOpts := tcpstate.HandshakeConnOptions{
		InitialRTO: 40 * time.Millisecond,
		MaxRTO:     200 * time.Millisecond,
		DelayedAck: 10 * time.Millisecond,
	}

	serverPktConn, err := wire.NewServerStealthPacketConn(hub.serverTransport, wire.ServerConnOptions{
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

	if serverOpts.SessionReapInterval == 0 {
		serverOpts.SessionReapInterval = 100 * time.Millisecond
	}
	runner, err := NewServerRunner(kharejCfg, serverPktConn, serverOpts)
	if err != nil {
		t.Fatalf("NewServerRunner: %v", err)
	}
	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("ServerRunner.Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Close() })

	var recMu sync.Mutex
	var records []dialRecord

	dialer := SessionDialerFunc(func(ctx context.Context, req DialRequest) (*StealthSession, error) {
		localIP := req.LocalIP
		if !localIP.IsValid() {
			if req.Family == FamilyIPv6 {
				localIP = netip.MustParseAddr("2001:db8:1::10")
			} else {
				localIP = netip.MustParseAddr("198.51.100.10")
			}
		}
		ct := hub.NewClientTransport(localIP, req.LocalPort)
		pktConn, err := wire.DialStealthPacketConn(ctx, ct, wire.ClientConnOptions{
			RemoteAddr: req.RemoteAddr,
			IfaceMTU:   1500,
			TLS: tls13.ClientOptions{
				SNI:         sni,
				Fingerprint: "chrome",
				PSK:         psk,
				RootCAs:     rootPool,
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
		sess, err := NewClientSession(pktConn, ClientSessionOptions{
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
		recMu.Lock()
		records = append(records, dialRecord{
			req:       req,
			localAddr: ct.LocalAddr(),
			transport: ct,
			sess:      sess,
		})
		recMu.Unlock()
		return sess, nil
	})

	return hub, runner, dialer, &records, &recMu
}

func TestE2E_MakeBeforeBreakProactiveRotation_IPv6CIDR(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, kharejCfg := newTestPairConfigs(t, "rot.example.test", psk)

	// Fast proactive rotation for deterministic test execution.
	iranCfg.Pool.Sessions = 1
	iranCfg.Pool.RotateMinDuration = irconfig.D(140 * time.Millisecond)
	iranCfg.Pool.RotateMaxDuration = irconfig.D(160 * time.Millisecond)
	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(true)

	// Start local TCP echo server that echoes everything until EOF.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}(c)
		}
	}()

	kharejCfg.AllowedTargets = []string{tcpLn.Addr().String()}
	hub, _, dialer, records, recMu := startTestServerAndDialer(t, iranCfg, kharejCfg, ServerOptions{})

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer:       dialer,
		DrainTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := pm.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer pm.Close()

	// Open active TCP stream before rotation happens.
	stream, err := pm.OpenStream(ctx, irconfig.ProtoTCP, tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Transfer 256 KiB slowly across the proactive rotation window (~350ms total)
	// so rotation occurs MID-TRANSFER while stream is active!
	const totalBytes = 256 * 1024
	const chunkSize = 8 * 1024
	sendData := make([]byte, totalBytes)
	_, _ = rand.Read(sendData)
	wantHash := sha256.Sum256(sendData)

	readDone := make(chan [32]byte, 1)
	readErr := make(chan error, 1)
	go func() {
		h := sha256.New()
		n, err := io.Copy(h, stream)
		if err != nil {
			readErr <- err
			return
		}
		if n != totalBytes {
			readErr <- io.ErrUnexpectedEOF
			return
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		readDone <- sum
	}()

	for off := 0; off < totalBytes; off += chunkSize {
		if _, err := stream.Write(sendData[off : off+chunkSize]); err != nil {
			t.Fatalf("stream.Write at %d: %v", off, err)
		}
		time.Sleep(12 * time.Millisecond) // 32 chunks * 12ms = ~384ms > 160ms rotation!
	}

	// Verify rotation already occurred WHILE this stream was still open and active!
	statsMid := pm.Stats()
	if statsMid.TotalRotations < 1 {
		t.Fatalf("expected >= 1 proactive rotation while stream was active, got %d", statsMid.TotalRotations)
	}

	// Old session MUST still be open (draining, NOT closed yet!) until our stream finishes.
	recMu.Lock()
	if len(*records) < 2 {
		recMu.Unlock()
		t.Fatalf("expected >= 2 dialed sessions after rotation, got %d", len(*records))
	}
	firstRec := (*records)[0]
	secondRec := (*records)[1]
	recMu.Unlock()

	if firstRec.sess.IsClosed() {
		t.Fatalf("make-before-break violated: old session closed before active stream completed!")
	}
	if !firstRec.sess.IsDraining() {
		t.Fatalf("expected old session to be marked draining")
	}

	// Half-close client write side -> echo server finishes echoing -> verify 0 dropped bytes!
	if cw, ok := stream.(interface{ CloseWrite() error }); !ok {
		t.Fatalf("TCP stream does not implement CloseWrite()")
	} else if err := cw.CloseWrite(); err != nil {
		t.Fatalf("stream.CloseWrite: %v", err)
	}

	select {
	case err := <-readErr:
		t.Fatalf("stream read error across rotation: %v", err)
	case gotHash := <-readDone:
		if gotHash != wantHash {
			t.Fatalf("data corruption across proactive rotation!")
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for active stream across rotation")
	}
	_ = stream.Close()

	// Wait briefly for old draining session to close gracefully via FIN now that activeStreams == 0.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if firstRec.sess.IsClosed() && firstRec.transport.finSent.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !firstRec.sess.IsClosed() {
		t.Fatalf("expected old draining session to close once active stream finished")
	}
	if firstRec.transport.finSent.Load() == 0 {
		t.Fatalf("expected graceful FIN sent on old session close, got 0")
	}
	if hub.rstCount.Load() != 0 {
		t.Fatalf("stealth stack must NEVER emit RST, got %d", hub.rstCount.Load())
	}

	// Verify fresh source port AND fresh randomized IPv6 inside ipv6_rotation_cidr!
	pfx := netip.MustParsePrefix(iranCfg.Network.IPv6RotationCIDR)
	if !pfx.Contains(firstRec.localAddr.Addr()) || !pfx.Contains(secondRec.localAddr.Addr()) {
		t.Fatalf("rotated IPv6 addresses outside %s: first=%s second=%s", pfx, firstRec.localAddr, secondRec.localAddr)
	}
	if firstRec.localAddr.Port() == secondRec.localAddr.Port() {
		t.Fatalf("expected fresh source port on rotation: first=%d second=%d", firstRec.localAddr.Port(), secondRec.localAddr.Port())
	}
	if firstRec.localAddr.Addr() == secondRec.localAddr.Addr() {
		t.Fatalf("expected fresh rotated IPv6 address on rotation: both=%s", firstRec.localAddr.Addr())
	}
}

func TestE2E_ZeroIdleChatter_SilentIdleLazyWakeAndFINClose(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, kharejCfg := newTestPairConfigs(t, "idle.example.test", psk)

	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(true)
	iranCfg.Stealth.Idle.IdleCloseMin = irconfig.D(120 * time.Millisecond)
	iranCfg.Stealth.Idle.IdleCloseMax = irconfig.D(150 * time.Millisecond)
	iranCfg.Stealth.Idle.KeepaliveMin = irconfig.D(50 * time.Millisecond)
	iranCfg.Stealth.Idle.KeepaliveMax = irconfig.D(80 * time.Millisecond)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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

	kharejCfg.AllowedTargets = []string{tcpLn.Addr().String()}
	hub, _, dialer, _, _ := startTestServerAndDialer(t, iranCfg, kharejCfg, ServerOptions{})

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{Dialer: dialer})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := pm.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer pm.Close()

	// 1. Before first stream: MUST be idle_sleeping with EXACTLY 0 wire packets!
	time.Sleep(180 * time.Millisecond)
	st0 := pm.Stats()
	if !st0.IdleSleeping || len(st0.Sessions) != 0 {
		t.Fatalf("expected idle_sleeping with 0 sessions before first stream: %+v", st0)
	}
	if hub.TotalPackets() != 0 {
		t.Fatalf("Zero-Idle-Chatter violated: %d packets emitted while idle before first stream!", hub.TotalPackets())
	}

	// 2. First stream lazily wakes up the pool and transfers data.
	conn, err := pm.OpenStream(ctx, irconfig.ProtoTCP, tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("lazy wake OpenStream: %v", err)
	}
	if pm.Stats().IdleSleeping {
		t.Fatalf("expected awake after OpenStream")
	}
	msg := []byte("hello zero-idle-chatter")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reply, msg) {
		t.Fatalf("echo mismatch: got %q want %q", reply, msg)
	}
	_ = conn.Close()

	// 3. Wait for randomized idle close -> graceful FIN -> back to idle_sleeping with 0 packets!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := pm.Stats()
		if st.IdleSleeping && len(st.Sessions) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stAfter := pm.Stats()
	if !stAfter.IdleSleeping || len(stAfter.Sessions) != 0 {
		t.Fatalf("expected return to idle_sleeping with 0 sessions: %+v", stAfter)
	}
	if hub.clientFINs.Load() == 0 {
		t.Fatalf("expected graceful FIN on idle close")
	}
	if hub.rstCount.Load() != 0 {
		t.Fatalf("expected 0 RSTs, got %d", hub.rstCount.Load())
	}

	// Allow any in-flight FIN+ACK reply from server to settle, then assert 0 new packets while sleeping.
	time.Sleep(50 * time.Millisecond)
	pktsAtSleep := hub.TotalPackets()
	time.Sleep(200 * time.Millisecond)
	if delta := hub.TotalPackets() - pktsAtSleep; delta != 0 {
		t.Fatalf("Zero-Idle-Chatter violated after re-entering sleep: %d extra packets emitted", delta)
	}
}

func TestE2E_KharejAllowlistRejection_TCPHalfClose_And_UDPRelay(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, kharejCfg := newTestPairConfigs(t, "relay.example.test", psk)

	// 1. Allowed TCP target: reads until EOF (half-close!), THEN writes 64 KiB trailing response!
	allowedTCPLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer allowedTCPLn.Close()

	trailingResp := make([]byte, 64*1024+19)
	_, _ = rand.Read(trailingResp)
	wantTrailingHash := sha256.Sum256(trailingResp)

	go func() {
		for {
			c, err := allowedTCPLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.ReadAll(conn) // Blocks until client's CloseWrite() propagates!
				_, _ = conn.Write(trailingResp)
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}(c)
		}
	}()

	// 2. Forbidden TCP target (must NEVER be dialed!).
	forbiddenTCPLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer forbiddenTCPLn.Close()
	var forbiddenTCPHits atomic.Int32
	go func() {
		for {
			c, err := forbiddenTCPLn.Accept()
			if err != nil {
				return
			}
			forbiddenTCPHits.Add(1)
			_ = c.Close()
		}
	}()

	// 3. Allowed UDP echo target.
	allowedUDPConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer allowedUDPConn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := allowedUDPConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = allowedUDPConn.WriteTo(buf[:n], addr)
		}
	}()

	// 4. Forbidden UDP target (must NEVER receive datagrams!).
	forbiddenUDPConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer forbiddenUDPConn.Close()
	var forbiddenUDPHits atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			_, _, err := forbiddenUDPConn.ReadFrom(buf)
			if err != nil {
				return
			}
			forbiddenUDPHits.Add(1)
		}
	}()

	// Configure Kharej fail-closed allowlist with ONLY the two allowed targets!
	kharejCfg.AllowedTargets = []string{
		allowedTCPLn.Addr().String(),
		allowedUDPConn.LocalAddr().String(),
	}

	_, runner, dialer, _, _ := startTestServerAndDialer(t, iranCfg, kharejCfg, ServerOptions{
		HalfCloseTimeout: 5 * time.Second,
		UDPIdleTimeout:   5 * time.Second,
	})

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{Dialer: dialer})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := pm.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer pm.Close()

	// --- A. Verify TCP Allowlist Rejection ---
	badTCP, err := pm.OpenStream(ctx, irconfig.ProtoTCP, forbiddenTCPLn.Addr().String())
	if err == nil {
		// Kharej must close stream immediately without dialing forbiddenTCPLn.
		_ = badTCP.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 16)
		if n, rerr := badTCP.Read(buf); n != 0 || rerr == nil {
			t.Fatalf("expected immediate close on disallowed TCP target, got n=%d err=%v", n, rerr)
		}
		_ = badTCP.Close()
	}

	// --- B. Verify UDP Allowlist Rejection ---
	badUDP, err := pm.OpenStream(ctx, irconfig.ProtoUDP, forbiddenUDPConn.LocalAddr().String())
	if err == nil {
		_ = badUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
		// Try sending a datagram; server already closed stream on header check.
		_, _ = badUDP.Write([]byte{0x00, 0x04, 't', 'e', 's', 't'})
		buf := make([]byte, 16)
		if n, rerr := badUDP.Read(buf); n != 0 || rerr == nil {
			t.Fatalf("expected immediate close on disallowed UDP target, got n=%d err=%v", n, rerr)
		}
		_ = badUDP.Close()
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && runner.Stats().RejectedTargets < 2 {
		time.Sleep(15 * time.Millisecond)
	}
	if runner.Stats().RejectedTargets < 2 {
		t.Fatalf("expected RejectedTargets >= 2, got %d", runner.Stats().RejectedTargets)
	}
	if forbiddenTCPHits.Load() != 0 || forbiddenUDPHits.Load() != 0 {
		t.Fatalf("forbidden backend was contacted! tcpHits=%d udpHits=%d",
			forbiddenTCPHits.Load(), forbiddenUDPHits.Load())
	}

	// --- C. Verify TCP Half-Close Propagation End-to-End ---
	tcpConn, err := pm.OpenStream(ctx, irconfig.ProtoTCP, allowedTCPLn.Addr().String())
	if err != nil {
		t.Fatalf("OpenStream allowed TCP: %v", err)
	}
	defer tcpConn.Close()

	if _, err := tcpConn.Write([]byte("request-before-half-close")); err != nil {
		t.Fatalf("tcpConn.Write: %v", err)
	}
	if err := tcpConn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatalf("tcpConn.CloseWrite: %v", err)
	}
	gotTrailing, err := io.ReadAll(tcpConn)
	if err != nil {
		t.Fatalf("tcpConn ReadAll trailing response: %v", err)
	}
	if sha256.Sum256(gotTrailing) != wantTrailingHash {
		t.Fatalf("TCP half-close trailing response mismatch: got %d bytes want %d", len(gotTrailing), len(trailingResp))
	}

	// --- D. Verify UDP 2-byte Big-Endian Length-Prefixed Relay ---
	udpStream, err := pm.OpenStream(ctx, irconfig.ProtoUDP, allowedUDPConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("OpenStream allowed UDP: %v", err)
	}
	defer udpStream.Close()

	// Send a zero-length keepalive frame (must be ignored cleanly by Kharej).
	if _, err := udpStream.Write([]byte{0x00, 0x00}); err != nil {
		t.Fatalf("write 0-len UDP frame: %v", err)
	}

	datagrams := [][]byte{
		[]byte("udp-packet-1"),
		bytes.Repeat([]byte{0xAB}, 1100),
		[]byte("final-udp-datagram"),
	}
	for i, dgram := range datagrams {
		frame := make([]byte, 2+len(dgram))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(dgram)))
		copy(frame[2:], dgram)
		if _, err := udpStream.Write(frame); err != nil {
			t.Fatalf("write UDP datagram %d: %v", i, err)
		}

		var hdr [2]byte
		if _, err := io.ReadFull(udpStream, hdr[:]); err != nil {
			t.Fatalf("read UDP header %d: %v", i, err)
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n != len(dgram) {
			t.Fatalf("UDP datagram %d length mismatch: got %d want %d", i, n, len(dgram))
		}
		got := make([]byte, n)
		if _, err := io.ReadFull(udpStream, got); err != nil {
			t.Fatalf("read UDP body %d: %v", i, err)
		}
		if !bytes.Equal(got, dgram) {
			t.Fatalf("UDP datagram %d payload mismatch", i)
		}
	}
}

func TestPoolManager_ReactiveBackoffNoTightSpin(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, _ := newTestPairConfigs(t, "backoff.example.test", psk)
	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(false)
	iranCfg.Pool.Sessions = 1

	var dialAttempts atomic.Int64
	dialer := SessionDialerFunc(func(_ context.Context, _ DialRequest) (*StealthSession, error) {
		dialAttempts.Add(1)
		return nil, errors.New("simulated dial failure / RST")
	})

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer:     dialer,
		BackoffMin: 40 * time.Millisecond,
		BackoffMax: 400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pm.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// Over 250ms with exponential backoff starting at 40ms (40, 80, 160...),
	// dial attempts must be bounded (1..5), proving there is NO tight-loop spin!
	time.Sleep(250 * time.Millisecond)
	_ = pm.Close()

	attempts := dialAttempts.Load()
	if attempts < 2 || attempts > 7 {
		t.Fatalf("expected bounded exponential backoff attempts in [2, 7] over 250ms, got %d", attempts)
	}
}

func TestE2E_ByteBudgetRotation_And_DualStackFailover(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, kharejCfg := newTestPairConfigs(t, "dual.example.test", psk)

	iranCfg.Network.Mode = irconfig.ModeDual
	iranCfg.Network.PreferIPv6 = irconfig.BoolPtr(true)
	iranCfg.Network.Failover.ProbeInterval = irconfig.D(5 * time.Second)
	iranCfg.Network.Failover.DownThreshold = 2
	iranCfg.Network.Failover.RecoverCooldown = irconfig.D(10 * time.Second)
	iranCfg.Pool.Sessions = 1
	iranCfg.Pool.RotateMinDuration = irconfig.D(10 * time.Minute)
	iranCfg.Pool.RotateMaxDuration = irconfig.D(20 * time.Minute)
	iranCfg.Pool.RotateMaxBytes = 32 * 1024 // Trigger byte-budget rotation after ~32 KiB
	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(true)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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

	kharejCfg.AllowedTargets = []string{tcpLn.Addr().String()}
	_, _, baseDialer, _, _ := startTestServerAndDialer(t, iranCfg, kharejCfg, ServerOptions{})

	var ipv6Blackout atomic.Bool
	wrappedDialer := SessionDialerFunc(func(ctx context.Context, req DialRequest) (*StealthSession, error) {
		if req.Family == FamilyIPv6 && ipv6Blackout.Load() {
			return nil, errors.New("ipv6 blackout")
		}
		return baseDialer.DialSession(ctx, req)
	})

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer:       wrappedDialer,
		DrainTimeout: 2 * time.Second,
		RandFloat64:  func() float64 { return 0.5 }, // Exact 1.0x multiplier for byte budget
		Prober: ProberFunc(func(_ context.Context, fam string) error {
			if fam == FamilyIPv6 && ipv6Blackout.Load() {
				return errors.New("ipv6 blackout")
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := pm.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer pm.Close()

	// 1. Transfer 64 KiB on IPv6 -> exceeds 32 KiB RotateMaxBytes -> triggers proactive byte rotation!
	conn1, err := pm.OpenStream(ctx, irconfig.ProtoTCP, tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("OpenStream IPv6: %v", err)
	}
	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)
	go func() {
		_, _ = conn1.Write(payload)
	}()
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(conn1, echoed); err != nil {
		t.Fatalf("ReadFull IPv6: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echo mismatch on IPv6")
	}
	_ = conn1.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && pm.Stats().TotalRotations < 1 {
		time.Sleep(25 * time.Millisecond)
	}
	st1 := pm.Stats()
	if st1.TotalRotations < 1 {
		t.Fatalf("expected byte-budget rotation >= 1, got %d", st1.TotalRotations)
	}
	if st1.ActiveFamily != FamilyIPv6 {
		t.Fatalf("expected active family ipv6 before blackout, got %s", st1.ActiveFamily)
	}

	// 2. Simulate IPv6 blackout -> 2 consecutive probe failures -> failover to IPv4!
	ipv6Blackout.Store(true)
	pm.Failover().ProbeOnce(ctx)
	pm.Failover().ProbeOnce(ctx)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := pm.Stats()
		if st.ActiveFamily == FamilyIPv4 && len(st.Sessions) > 0 && st.Sessions[0].Family == FamilyIPv4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	st2 := pm.Stats()
	if st2.ActiveFamily != FamilyIPv4 || st2.FailoverState != FailoverStateFailedOver {
		t.Fatalf("expected failed_over on ipv4, got family=%s state=%s", st2.ActiveFamily, st2.FailoverState)
	}

	// Verify new TCP stream succeeds transparently over IPv4 after failover!
	conn2, err := pm.OpenStream(ctx, irconfig.ProtoTCP, tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("OpenStream IPv4 after failover: %v", err)
	}
	msg := []byte("ipv4-failover-ok")
	if _, err := conn2.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn2, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("IPv4 failover echo mismatch: %q", got)
	}
	_ = conn2.Close()
}

func TestPoolManager_AutoModeTLS13RetryCooldownAndProbeTimeout(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, _ := newTestPairConfigs(t, "auto-cooldown.example.test", psk)
	iranCfg.Network.Mode = irconfig.ModeDual
	iranCfg.Stealth.Mode = irconfig.StealthModeAuto
	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(false)

	fc := newFakeClock(time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC))

	noopDialer := SessionDialerFunc(func(_ context.Context, _ DialRequest) (*StealthSession, error) {
		return nil, errors.New("unused")
	})

	pmAuto, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer:      noopDialer,
		Clock:       fc,
		PingTimeout: 3 * time.Second, // < 10s, must be raised to >= 10s in auto mode
	})
	if err != nil {
		t.Fatalf("NewPoolManager(auto): %v", err)
	}
	if pmAuto.Failover().probeTimeout < 10*time.Second {
		t.Fatalf("expected FailoverOptions.ProbeTimeout >= 10s in auto mode, got %s", pmAuto.Failover().probeTimeout)
	}

	// Non-auto mode keeps configured PingTimeout.
	tlsCfg := *iranCfg
	tlsCfg.Stealth.Mode = irconfig.StealthModeTLS13Real
	pmTLS, err := NewPoolManager(&tlsCfg, PoolManagerOptions{
		Dialer:      noopDialer,
		Clock:       fc,
		PingTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPoolManager(tls13_real): %v", err)
	}
	if pmTLS.Failover().probeTimeout != 3*time.Second {
		t.Fatalf("expected FailoverOptions.ProbeTimeout == 3s in tls13_real mode, got %s", pmTLS.Failover().probeTimeout)
	}

	// Simulate fallback to stateless_psk at T=0 -> stamps lastTLS13RetryNs.
	pmAuto.recordActiveStealthMode(irconfig.StealthModeStatelessPSK)
	if !pmAuto.stickyStateless.Load() {
		t.Fatal("expected stickyStateless=true after stateless_psk fallback")
	}

	// Within the 15m cooldown window, rotating sessions must NOT retry tls13_real.
	fc.Advance(14 * time.Minute)
	if pmAuto.allowTLS13RecoveryRetry() {
		t.Fatal("expected allowTLS13RecoveryRetry=false at 14m (< 15m cooldown)")
	}
	reqWithin, err := pmAuto.buildDialRequestWithProbe(FamilyIPv6, pmAuto.allowTLS13RecoveryRetry())
	if err != nil {
		t.Fatalf("buildDialRequestWithProbe: %v", err)
	}
	if reqWithin.StealthMode != irconfig.StealthModeStatelessPSK {
		t.Fatalf("expected stateless_psk during cooldown, got %q", reqWithin.StealthMode)
	}

	// Advance past 15m cooldown -> launch 8 concurrent rotations; EXACTLY 1 must win the CAS!
	fc.Advance(2 * time.Minute)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if pmAuto.allowTLS13RecoveryRetry() {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("expected exactly 1 rotating session to probe tls13_real per 15m window, got %d", got)
	}

	// Immediately afterwards, another rotation is again rate-limited until another 15m passes.
	if pmAuto.allowTLS13RecoveryRetry() {
		t.Fatal("expected subsequent retry within new 15m window to be rate-limited")
	}

	// After another 15m, one probe is permitted again, and building its DialRequest yields "auto".
	fc.Advance(15 * time.Minute)
	retry := pmAuto.allowTLS13RecoveryRetry()
	if !retry {
		t.Fatal("expected retry to be allowed after second 15m window")
	}
	reqProbe, err := pmAuto.buildDialRequestWithProbe(FamilyIPv6, retry)
	if err != nil {
		t.Fatalf("buildDialRequestWithProbe: %v", err)
	}
	if reqProbe.StealthMode != irconfig.StealthModeAuto {
		t.Fatalf("expected auto mode for winning probe session, got %q", reqProbe.StealthMode)
	}
}

func TestStaleSilentSession_ZeroChatterProbeAndEvict(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, kharejCfg := newTestPairConfigs(t, "stale-probe.example.test", psk)
	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(true)
	iranCfg.Stealth.Idle.IdleCloseMin = irconfig.D(10 * time.Minute)
	iranCfg.Stealth.Idle.IdleCloseMax = irconfig.D(15 * time.Minute)
	iranCfg.Pool.Sessions = 1

	// Simple loopback echo target on Kharej.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	kharejCfg.AllowedTargets = []string{echoLn.Addr().String()}

	_, _, dialer, records, recMu := startTestServerAndDialer(t, iranCfg, kharejCfg, ServerOptions{})

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer:               dialer,
		StaleSilentThreshold: 80 * time.Millisecond,
		StaleProbeTimeout:    250 * time.Millisecond,
		StreamOpenTimeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pm.Start(ctx); err != nil {
		t.Fatalf("pm.Start: %v", err)
	}
	defer pm.Close()

	// 1. Open initial stream to establish session #1 and populate LastRxAt.
	c1, err := pm.OpenStream(ctx, irconfig.ProtoTCP, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("initial OpenStream: %v", err)
	}
	msg1 := []byte("hello-before-idle")
	if _, err := c1.Write(msg1); err != nil {
		t.Fatalf("c1.Write: %v", err)
	}
	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(c1, got1); err != nil {
		t.Fatalf("c1.ReadFull: %v", err)
	}
	if !bytes.Equal(got1, msg1) {
		t.Fatalf("echo1 mismatch: got %q want %q", got1, msg1)
	}
	_ = c1.Close()

	recMu.Lock()
	if len(*records) != 1 {
		recMu.Unlock()
		t.Fatalf("expected 1 dialed session, got %d", len(*records))
	}
	firstRec := (*records)[0]
	recMu.Unlock()

	// 2. Simulate intermediate NAT/DPI silently dropping session #1 while idle for > threshold.
	firstRec.transport.blackhole.Store(true)
	time.Sleep(120 * time.Millisecond)

	// 3. First OpenStream after silence must probe session #1, evict it on blackhole,
	// dial session #2 transparently, and succeed on the very first call!
	openStart := time.Now()
	c2, err := pm.OpenStream(ctx, irconfig.ProtoTCP, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("post-idle OpenStream failed: %v", err)
	}
	defer c2.Close()
	if elapsed := time.Since(openStart); elapsed > 2*time.Second {
		t.Fatalf("post-idle OpenStream took too long (%v); stale probe should evict fast", elapsed)
	}

	msg2 := []byte("hello-after-evict")
	if _, err := c2.Write(msg2); err != nil {
		t.Fatalf("c2.Write: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(c2, got2); err != nil {
		t.Fatalf("c2.ReadFull: %v", err)
	}
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("echo2 mismatch: got %q want %q", got2, msg2)
	}

	recMu.Lock()
	dialCount := len(*records)
	recMu.Unlock()
	if dialCount < 2 {
		t.Fatalf("expected stale blackholed session to be replaced by a fresh dial, got %d total dials", dialCount)
	}
	if !firstRec.sess.IsClosed() {
		t.Fatal("expected evicted stale session #1 to be closed")
	}
}

type subflowCaptureDialer struct {
	base     SessionDialer
	subReqCh chan DialRequest
}

func (d *subflowCaptureDialer) DialSession(ctx context.Context, req DialRequest) (*StealthSession, error) {
	return d.base.DialSession(ctx, req)
}

func (d *subflowCaptureDialer) DialSubflow(ctx context.Context, req DialRequest) (net.PacketConn, error) {
	select {
	case d.subReqCh <- req:
	default:
	}
	return nil, errors.New("captured subflow request")
}

func TestSubflowAutoStealthPreservedAcrossFamilies(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, kharejCfg := newTestPairConfigs(t, "subflow-auto.example.test", psk)
	iranCfg.Transport.Engine = irconfig.EngineV2
	kharejCfg.Transport.Engine = irconfig.EngineV2
	iranCfg.Stealth.Mode = irconfig.StealthModeAuto
	iranCfg.Stealth.Desync.Strategy = irconfig.DesyncStrategyAuto
	iranCfg.Network.Mode = irconfig.ModeDual
	iranCfg.Network.PreferIPv6 = irconfig.BoolPtr(true)
	iranCfg.Network.Multipath.Enabled = true
	iranCfg.Network.Multipath.Mode = irconfig.MultipathModeAuto
	iranCfg.Network.Multipath.BondDualStack = true
	iranCfg.Pool.Sessions = 1

	_, _, baseDialer, _, _ := startTestServerAndDialer(t, iranCfg, kharejCfg, ServerOptions{})
	capDialer := &subflowCaptureDialer{
		base:     baseDialer,
		subReqCh: make(chan DialRequest, 4),
	}

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer: capDialer,
	})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pm.Start(ctx); err != nil {
		t.Fatalf("pm.Start: %v", err)
	}
	defer pm.Close()

	// Dial primary IPv6 session (resolves to tls13_real on clean IPv6).
	ms, err := pm.dialManagedSession(ctx, FamilyIPv6)
	if err != nil {
		t.Fatalf("dialManagedSession(ipv6): %v", err)
	}
	defer ms.sess.Close()

	if got := ms.sess.StealthMode(); got != irconfig.StealthModeTLS13Real {
		t.Fatalf("expected clean IPv6 primary to resolve to %q, got %q", irconfig.StealthModeTLS13Real, got)
	}

	// Secondary IPv4 subflow MUST still receive StealthMode="auto" and DesyncStrategy="auto"
	// so SYN-dropped IPv4 can independently fall back to Zero-SYN stateless_psk!
	select {
	case subReq := <-capDialer.subReqCh:
		if subReq.Family != FamilyIPv4 {
			t.Fatalf("expected secondary subflow family %q, got %q", FamilyIPv4, subReq.Family)
		}
		if subReq.StealthMode != irconfig.StealthModeAuto {
			t.Fatalf("expected secondary IPv4 subflow StealthMode %q, got %q", irconfig.StealthModeAuto, subReq.StealthMode)
		}
		if subReq.DesyncStrategy != irconfig.DesyncStrategyAuto {
			t.Fatalf("expected secondary IPv4 subflow DesyncStrategy %q, got %q", irconfig.DesyncStrategyAuto, subReq.DesyncStrategy)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for secondary IPv4 DialSubflow request")
	}
}

func TestIdleWake_FailoverDeadBackupFallsBackToPreferred(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, kharejCfg := newTestPairConfigs(t, "idle-failover.example.test", psk)
	iranCfg.Network.Mode = irconfig.ModeDual
	iranCfg.Network.PreferIPv6 = irconfig.BoolPtr(true)
	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(true)
	iranCfg.Stealth.Idle.IdleCloseMin = irconfig.D(60 * time.Millisecond)
	iranCfg.Stealth.Idle.IdleCloseMax = irconfig.D(60 * time.Millisecond)
	iranCfg.Pool.Sessions = 1

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	kharejCfg.AllowedTargets = []string{echoLn.Addr().String()}

	_, _, baseDialer, _, _ := startTestServerAndDialer(t, iranCfg, kharejCfg, ServerOptions{})

	// Simulate an L4-blocked IPv4 backup while IPv6 preferred is healthy.
	var ipv4Attempts atomic.Int64
	var ipv6Attempts atomic.Int64
	blockingDialer := SessionDialerFunc(func(ctx context.Context, req DialRequest) (*StealthSession, error) {
		if req.Family == FamilyIPv4 {
			ipv4Attempts.Add(1)
			return nil, errors.New("simulated ipv4 L4 drop")
		}
		ipv6Attempts.Add(1)
		return baseDialer.DialSession(ctx, req)
	})

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer:            blockingDialer,
		DialTimeout:       2 * time.Second,
		StreamOpenTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pm.Start(ctx); err != nil {
		t.Fatalf("pm.Start: %v", err)
	}
	defer pm.Close()

	// Case 1: Pool is idle_sleeping AND wedged in failed_over on dead ipv4.
	// Waking via OpenStream MUST fall back immediately to ipv6 and recover FailoverController.
	pm.failover.ReportStall(FamilyIPv6)
	if pm.failover.ActiveFamily() != FamilyIPv4 || !pm.idle.IsSleeping() {
		t.Fatalf("precondition failed: active=%s sleeping=%v", pm.failover.ActiveFamily(), pm.idle.IsSleeping())
	}

	c1, err := pm.OpenStream(ctx, irconfig.ProtoTCP, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("OpenStream from failed_over+idle must succeed via ipv6 fallback: %v", err)
	}
	msg := []byte("wake-ok")
	if _, err := c1.Write(msg); err != nil {
		t.Fatalf("c1.Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, got); err != nil {
		t.Fatalf("c1.ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got %q want %q", got, msg)
	}
	_ = c1.Close()

	if pm.failover.ActiveFamily() != FamilyIPv6 || pm.failover.State() != FailoverStatePreferredActive {
		t.Fatalf("expected failover recovered to ipv6/preferred_active, got %s/%s", pm.failover.ActiveFamily(), pm.failover.State())
	}
	if ipv4Attempts.Load() == 0 || ipv6Attempts.Load() == 0 {
		t.Fatalf("expected fallback path ipv4->ipv6, got ipv4=%d ipv6=%d", ipv4Attempts.Load(), ipv6Attempts.Load())
	}

	// Case 2: Fail over to dead ipv4 again, then let idle close put pool to sleep.
	// handleIdleClose must reset failover back to preferred (ipv6) so next wake dials ipv6 directly.
	pm.failover.ReportStall(FamilyIPv6)
	deadline := time.Now().Add(2 * time.Second)
	for (!pm.idle.IsSleeping() || pm.sessionCount() > 0 || pm.failover.ActiveFamily() != FamilyIPv6) && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !pm.idle.IsSleeping() {
		t.Fatal("expected pool to re-enter idle_sleeping after IdleCloseMin")
	}
	if pm.failover.ActiveFamily() != FamilyIPv6 || pm.failover.State() != FailoverStatePreferredActive {
		t.Fatalf("expected handleIdleClose to reset failover to ipv6/preferred_active, got %s/%s", pm.failover.ActiveFamily(), pm.failover.State())
	}

	v4Before := ipv4Attempts.Load()
	c2, err := pm.OpenStream(ctx, irconfig.ProtoTCP, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("second post-idle OpenStream failed: %v", err)
	}
	_ = c2.Close()
	if ipv4Attempts.Load() != v4Before {
		t.Fatalf("expected direct ipv6 wake after idle reset (no wasted ipv4 dial), ipv4 attempts rose %d -> %d", v4Before, ipv4Attempts.Load())
	}
}
