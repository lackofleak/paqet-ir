package pool

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/bridge"
	"paqet/internal/irconfig"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
	"paqet/internal/stealth/wire"
)

// selectiveDropHub allows dropping specific Data Mode packets by predicate to prove
// UDP datagram bypass has zero Head-of-Line blocking when a packet is lost.
type selectiveDropHub struct {
	serverAddr netip.AddrPort
	dropNext   atomic.Int32 // Drop next N client->server Data Mode packets matching minLen
	dropMinLen atomic.Int32
	dropCount  atomic.Uint64

	mu       sync.RWMutex
	clients  map[netip.AddrPort]*selClientTr
	srvTr    *selServerTr
	nextPort uint32
}

func newSelectiveDropHub(serverAddr netip.AddrPort) *selectiveDropHub {
	h := &selectiveDropHub{
		serverAddr: serverAddr,
		clients:    make(map[netip.AddrPort]*selClientTr),
		nextPort:   43000,
	}
	h.srvTr = &selServerTr{
		hub:     h,
		local:   serverAddr,
		rxCh:    make(chan tcpstate.Segment, 2048),
		closeCh: make(chan struct{}),
	}
	return h
}

func (h *selectiveDropHub) newClient(ip netip.Addr) *selClientTr {
	port := uint16(atomic.AddUint32(&h.nextPort, 1))
	ap := netip.AddrPortFrom(ip.Unmap(), port)
	c := &selClientTr{
		hub:     h,
		local:   ap,
		rxCh:    make(chan tcpstate.Segment, 2048),
		closeCh: make(chan struct{}),
	}
	h.mu.Lock()
	h.clients[ap] = c
	h.mu.Unlock()
	return c
}

type selClientTr struct {
	hub       *selectiveDropHub
	local     netip.AddrPort
	rxCh      chan tcpstate.Segment
	closeCh   chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
}

func (c *selClientTr) Send(seg tcpstate.Segment) error {
	if c.closed.Load() {
		return tcpstate.ErrClosed
	}
	// Optionally drop a specific Data Mode segment to test zero-HoL bypass.
	minLen := int(c.hub.dropMinLen.Load())
	if len(seg.Payload) >= 5 && seg.Payload[0] == 0x17 && len(seg.Payload) >= minLen {
		for {
			rem := c.hub.dropNext.Load()
			if rem <= 0 {
				break
			}
			if c.hub.dropNext.CompareAndSwap(rem, rem-1) {
				c.hub.dropCount.Add(1)
				return nil
			}
		}
	}
	cp := seg.Clone()
	cp.Local, cp.Remote = cp.Remote, cp.Local
	select {
	case c.hub.srvTr.rxCh <- cp:
		return nil
	case <-c.hub.srvTr.closeCh:
		return tcpstate.ErrClosed
	}
}

func (c *selClientTr) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-c.rxCh:
		return seg, nil
	case <-c.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (c *selClientTr) LocalAddr() netip.AddrPort { return c.local }
func (c *selClientTr) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}

type selServerTr struct {
	hub       *selectiveDropHub
	local     netip.AddrPort
	rxCh      chan tcpstate.Segment
	closeCh   chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
}

func (s *selServerTr) Send(seg tcpstate.Segment) error {
	if s.closed.Load() {
		return tcpstate.ErrClosed
	}
	s.hub.mu.RLock()
	cli := s.hub.clients[seg.Remote]
	s.hub.mu.RUnlock()
	if cli == nil {
		return nil
	}
	cp := seg.Clone()
	cp.Local, cp.Remote = cp.Remote, cp.Local
	select {
	case cli.rxCh <- cp:
	default:
	}
	return nil
}

func (s *selServerTr) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-s.rxCh:
		return seg, nil
	case <-s.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (s *selServerTr) LocalAddr() netip.AddrPort { return s.local }
func (s *selServerTr) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closeCh)
	})
	return nil
}

func startUDPEchoTarget(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo target: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		wg.Wait()
	}
}

func TestUDPDatagramBypass_ZeroHoL_Allowlist_OversizeFallback_BothModes(t *testing.T) {
	modes := []string{irconfig.StealthModeTLS13Real, irconfig.StealthModeStatelessPSK}
	for _, stealthMode := range modes {
		t.Run(stealthMode, func(t *testing.T) {
			cert, rootPool := generatePoolTestCert(t, "udp-bypass.example.com")
			psk := make([]byte, tls13.PSKLen)
			_, _ = rand.Read(psk)
			pskHex := hex.EncodeToString(psk)

			allowedTarget, stopAllowed := startUDPEchoTarget(t)
			defer stopAllowed()
			forbiddenTarget, stopForbidden := startUDPEchoTarget(t)
			defer stopForbidden()

			serverAP := netip.MustParseAddrPort("203.0.113.77:2443")
			hub := newSelectiveDropHub(serverAP)
			defer hub.srvTr.Close()

			kharejCfg := &irconfig.Config{
				Role:     irconfig.RoleKharej,
				Instance: "kharej-udp",
				Network: irconfig.NetworkConfig{
					Mode:       irconfig.ModeIPv4,
					PeerIPv4:   "198.51.100.20",
					TunnelPort: 2443,
					MTUIPv4:    1320,
				},
				Stealth: irconfig.StealthConfig{
					Mode:   stealthMode,
					Cipher: irconfig.CipherAES128GCM,
					SNI:    "udp-bypass.example.com",
					PSK:    pskHex,
				},
				Transport: irconfig.TransportConfig{
					Profile: irconfig.ProfileBalanced,
					UDPMode: irconfig.UDPModeDatagram,
				},
				AllowedTargets: []string{allowedTarget},
			}
			kharejCfg.ApplyDefaults()

			iranCfg := &irconfig.Config{
				Role:     irconfig.RoleIran,
				Instance: "iran-udp",
				Network: irconfig.NetworkConfig{
					Mode:       irconfig.ModeIPv4,
					PeerIPv4:   "203.0.113.77",
					TunnelPort: 2443,
					MTUIPv4:    1320,
				},
				Stealth: irconfig.StealthConfig{
					Mode:   stealthMode,
					Cipher: irconfig.CipherAES128GCM,
					SNI:    "udp-bypass.example.com",
					PSK:    pskHex,
				},
				Pool: irconfig.PoolConfig{Sessions: 1},
				Transport: irconfig.TransportConfig{
					Profile: irconfig.ProfileBalanced,
					UDPMode: irconfig.UDPModeDatagram,
				},
				Forwards: []irconfig.ForwardConfig{
					{Name: "udp-ok", Protocol: irconfig.ProtoUDP, Listen: "127.0.0.1:0", Target: allowedTarget},
					{Name: "udp-denied", Protocol: irconfig.ProtoUDP, Listen: "127.0.0.1:0", Target: forbiddenTarget},
				},
			}
			iranCfg.ApplyDefaults()

			srvPkt, err := wire.NewServerStealthPacketConn(hub.srvTr, wire.ServerConnOptions{
				IfaceMTU:    1500,
				BaseMTUIPv4: 1320,
				StealthMode: stealthMode,
				TLS: tls13.ServerOptions{
					PSK:            psk,
					Cipher:         irconfig.CipherAES128GCM,
					GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
				},
			})
			if err != nil {
				t.Fatalf("NewServerStealthPacketConn: %v", err)
			}

			srvRunner, err := NewServerRunner(kharejCfg, srvPkt, ServerOptions{IfaceMTU: 1500, UDPIdleTimeout: 5 * time.Second})
			if err != nil {
				t.Fatalf("NewServerRunner: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			if err := srvRunner.Start(ctx); err != nil {
				t.Fatalf("srvRunner.Start: %v", err)
			}
			defer srvRunner.Close()

			dialer := SessionDialerFunc(func(dCtx context.Context, req DialRequest) (*StealthSession, error) {
				tr := hub.newClient(netip.MustParseAddr("198.51.100.20"))
				pktConn, err := wire.DialStealthPacketConn(dCtx, tr, wire.ClientConnOptions{
					RemoteAddr:  req.RemoteAddr,
					IfaceMTU:    1500,
					BaseMTUIPv4: 1320,
					StealthMode: stealthMode,
					TLS: tls13.ClientOptions{
						SNI:         "udp-bypass.example.com",
						Fingerprint: "chrome",
						Cipher:      irconfig.CipherAES128GCM,
						PSK:         psk,
						RootCAs:     rootPool,
					},
				})
				if err != nil {
					_ = tr.Close()
					return nil, err
				}
				return NewClientSession(pktConn, ClientSessionOptions{
					ID:         req.SessionID,
					Family:     req.Family,
					RemoteAddr: req.RemoteAddr,
					IfaceMTU:   1500,
					Config:     iranCfg,
				})
			})

			pm, err := NewPoolManager(iranCfg, PoolManagerOptions{Dialer: dialer})
			if err != nil {
				t.Fatalf("NewPoolManager: %v", err)
			}
			if err := pm.Start(ctx); err != nil {
				t.Fatalf("pm.Start: %v", err)
			}
			defer pm.Close()

			br, err := bridge.New(iranCfg.Forwards, pm, bridge.Options{UDPIdleTimeout: 300 * time.Millisecond})
			if err != nil {
				t.Fatalf("bridge.New: %v", err)
			}
			if err := br.Start(ctx); err != nil {
				t.Fatalf("br.Start: %v", err)
			}
			defer br.Close()

			addrs := br.BoundAddrs()

			// 1. Verify unreliable zero-HoL datagram bypass: drop packet #3 on the wire and verify
			//    packets #4..#10 arrive IMMEDIATELY without stalling!
			c, err := net.DialTimeout("udp", addrs["udp-ok"], 5*time.Second)
			if err != nil {
				t.Fatalf("dial udp-ok: %v", err)
			}
			defer c.Close()

			// Warm up NAT registration with packet #0.
			warm := make([]byte, 128)
			binary.BigEndian.PutUint32(warm[:4], 0)
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(warm); err != nil {
				t.Fatalf("write warm: %v", err)
			}
			rxBuf := make([]byte, 8192)
			if n, err := c.Read(rxBuf); err != nil || n != len(warm) {
				t.Fatalf("read warm: n=%d err=%v", n, err)
			}

			// Now drop exactly 1 packet (packet #3, 180B) on the wire!
			hub.dropMinLen.Store(160)
			hub.dropNext.Store(1)

			sendStart := time.Now()
			for seq := uint32(1); seq <= 10; seq++ {
				pkt := make([]byte, 180)
				binary.BigEndian.PutUint32(pkt[:4], seq)
				if _, err := c.Write(pkt); err != nil {
					t.Fatalf("write seq %d: %v", seq, err)
				}
				time.Sleep(2 * time.Millisecond)
			}

			received := make(map[uint32]bool)
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			for len(received) < 9 {
				n, err := c.Read(rxBuf)
				if err != nil {
					break
				}
				if n >= 4 {
					received[binary.BigEndian.Uint32(rxBuf[:4])] = true
				}
			}
			elapsed := time.Since(sendStart)
			if len(received) != 9 {
				t.Fatalf("expected 9 of 10 datagrams delivered (1 dropped, 0 HoL stall), got %d (drops=%d)", len(received), hub.dropCount.Load())
			}
			if elapsed > 400*time.Millisecond {
				t.Fatalf("subsequent datagrams stalled behind dropped packet: elapsed=%s", elapsed)
			}
			if ps := pm.Stats(); ps.UDPBypassPackets < 18 {
				t.Fatalf("expected UDP bypass telemetry >= 18 packets, got %d", ps.UDPBypassPackets)
			}

			// 2. Oversize UDP datagram (> MaxPayloadSize) falls back seamlessly over control stream!
			oversize := bytes.Repeat([]byte{0xE7}, 3500)
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := c.Write(oversize); err != nil {
				t.Fatalf("write oversize: %v", err)
			}
			n, err := c.Read(rxBuf)
			if err != nil || !bytes.Equal(rxBuf[:n], oversize) {
				t.Fatalf("oversize fallback failed: n=%d err=%v", n, err)
			}

			// 3. Strict Kharej allowlist enforcement: forbidden target MUST be rejected!
			beforeRej := srvRunner.Stats().RejectedTargets
			badConn, err := net.DialTimeout("udp", addrs["udp-denied"], 5*time.Second)
			if err != nil {
				t.Fatalf("dial udp-denied: %v", err)
			}
			defer badConn.Close()
			_, _ = badConn.Write([]byte("must-be-blocked"))
			_ = badConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if n, err := badConn.Read(rxBuf); err == nil && n > 0 {
				t.Fatalf("SECURITY FAILURE: forbidden UDP datagram target replied with %d bytes!", n)
			}
			if afterRej := srvRunner.Stats().RejectedTargets; afterRej <= beforeRej {
				t.Fatalf("expected Kharej RejectedTargets to increment (before=%d after=%d)", beforeRej, afterRej)
			}
		})
	}
}
