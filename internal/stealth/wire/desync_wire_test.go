package wire

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/desync"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
)

// dpiCensorMode selects which Iran-style DPI middlebox behavior simDPIMiddlebox enforces.
type dpiCensorMode int

const (
	dpiModeNone dpiCensorMode = iota
	// Mode 1: SNI-Inspecting DPI — drops any single TCP segment carrying targetSNI in plaintext.
	dpiModeSNIInspect
	// Mode 2: Stateful DPI with Hop Limit — DPI sits at dpiHop (3), server at serverHop (10).
	// Drops real ClientHello (even if split!) UNLESS the 4-tuple was first poisoned by a decoy
	// ClientHello at the same Seq that reached the DPI (TTL >= dpiHop) and never reached the server
	// (either TTL < serverHop or corrupted TCP checksum).
	dpiModeStatefulHopLimit
	// Mode 3: 100% SYN-Drop + PA-Filter Censor — drops all SYN packets and all plain PSH+ACK packets
	// in both directions.
	dpiModeSynDropAndPAFilter
)

type simDPIMiddlebox struct {
	mode       dpiCensorMode
	targetSNI  []byte
	dpiHop     uint8
	serverHop  uint8
	serverAddr netip.AddrPort

	mu           sync.Mutex
	clients      map[netip.AddrPort]*simDPIEndpoint
	server       *simDPIEndpoint
	poisonedSeq  map[tcpstate.FlowKey]uint32
	seenFlows    map[tcpstate.FlowKey]bool
	clientPort   uint16

	droppedSNI    atomic.Uint64
	droppedSYN    atomic.Uint64
	droppedPA     atomic.Uint64
	expiredDecoys atomic.Uint64
	badSumDropped atomic.Uint64
	poisonedHits  atomic.Uint64
}

func newSimDPIMiddlebox(mode dpiCensorMode, serverAddr netip.AddrPort, targetSNI string) *simDPIMiddlebox {
	m := &simDPIMiddlebox{
		mode:        mode,
		targetSNI:   []byte(targetSNI),
		dpiHop:      3,
		serverHop:   10,
		serverAddr:  serverAddr,
		clients:     make(map[netip.AddrPort]*simDPIEndpoint),
		poisonedSeq: make(map[tcpstate.FlowKey]uint32),
		seenFlows:   make(map[tcpstate.FlowKey]bool),
		clientPort:  41000,
	}
	m.server = &simDPIEndpoint{
		hub:     m,
		local:   serverAddr,
		isSrv:   true,
		srcMAC:  net.HardwareAddr{0x02, 0xdd, 0x00, 0x00, 0x00, 0x02},
		dstMAC:  net.HardwareAddr{0x02, 0xdd, 0x00, 0x00, 0x00, 0x01},
		rxCh:    make(chan tcpstate.Segment, 2048),
		closeCh: make(chan struct{}),
	}
	return m
}

func (m *simDPIMiddlebox) newClientTransport(clientIP netip.Addr) RawTransport {
	m.mu.Lock()
	port := m.clientPort
	m.clientPort++
	ap := netip.AddrPortFrom(clientIP.Unmap(), port)
	ep := &simDPIEndpoint{
		hub:     m,
		local:   ap,
		isSrv:   false,
		srcMAC:  net.HardwareAddr{0x02, 0xdd, 0x00, 0x00, 0x00, 0x01},
		dstMAC:  net.HardwareAddr{0x02, 0xdd, 0x00, 0x00, 0x00, 0x02},
		rxCh:    make(chan tcpstate.Segment, 2048),
		closeCh: make(chan struct{}),
	}
	m.clients[ap] = ep
	m.mu.Unlock()
	return ep
}

type simDPIEndpoint struct {
	hub       *simDPIMiddlebox
	local     netip.AddrPort
	isSrv     bool
	srcMAC    net.HardwareAddr
	dstMAC    net.HardwareAddr
	rxCh      chan tcpstate.Segment
	closed    atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
}

func (e *simDPIEndpoint) LocalAddr() netip.AddrPort { return e.local }

func (e *simDPIEndpoint) SendBatch(segs []tcpstate.Segment) error {
	for _, s := range segs {
		if err := e.Send(s); err != nil {
			return err
		}
	}
	return nil
}

func (e *simDPIEndpoint) Send(seg tcpstate.Segment) error {
	if e.closed.Load() {
		return tcpstate.ErrClosed
	}

	// Encode with the real zero-alloc fast codec to test real wire TTL/HopLim/Flags/Checksums!
	frame, err := EncodeSegmentInto(nil, e.srcMAC, e.dstMAC, seg)
	if err != nil {
		return err
	}
	validCsum := VerifyTCPChecksum(frame)
	decoded, err := DecodeSegment(frame, nil)
	if err != nil {
		return err
	}

	hub := e.hub
	var hopLimit uint8
	if decoded.Local.Addr().Is6() {
		hopLimit = decoded.IPv6HopLim
	} else {
		hopLimit = decoded.IPv4TTL
	}

	// Client -> Server path passes through the simulated Iran DPI middlebox at hop 3,
	// then onward to the Foreign (Kharej) server at hop 10.
	if !e.isSrv {
		// 1. Check if packet even reaches the DPI at hop 3.
		if hopLimit < hub.dpiHop {
			hub.expiredDecoys.Add(1)
			return nil
		}

		// 2. Apply DPI inspection at hop 3.
		switch hub.mode {
		case dpiModeSNIInspect:
			if len(decoded.Payload) > 0 && bytes.Contains(decoded.Payload, hub.targetSNI) {
				hub.droppedSNI.Add(1)
				return nil
			}

		case dpiModeStatefulHopLimit:
			flowKey := decoded.FlowKey()
			// Genuine benign decoy ClientHello (explicit non-target SNI) poisons the DPI's flow table!
			if sniStart, sniEnd, ok := desync.FindTLSClientHelloSNIOffset(decoded.Payload); ok {
				sni := decoded.Payload[sniStart:sniEnd]
				if !bytes.Equal(sni, hub.targetSNI) {
					hub.mu.Lock()
					hub.poisonedSeq[flowKey] = decoded.Seq
					hub.poisonedHits.Add(1)
					hub.mu.Unlock()
				}
			}
			// Any segment carrying targetSNI is dropped UNLESS the flow was already poisoned by a decoy!
			if len(decoded.Payload) > 0 && bytes.Contains(decoded.Payload, hub.targetSNI) {
				hub.mu.Lock()
				_, poisoned := hub.poisonedSeq[flowKey]
				hub.mu.Unlock()
				if !poisoned {
					hub.droppedSNI.Add(1)
					return nil
				}
			}

		case dpiModeSynDropAndPAFilter:
			if decoded.Flags.SYN && !decoded.Flags.ACK {
				hub.droppedSYN.Add(1)
				return nil
			}
			// Drop standard PSH+ACK data packets (plain PA without FIN/ECE/CWR/URG).
			if len(decoded.Payload) > 0 &&
				decoded.Flags.PSH && decoded.Flags.ACK &&
				!decoded.Flags.FIN && !decoded.Flags.ECE && !decoded.Flags.CWR && !decoded.Flags.URG {
				hub.droppedPA.Add(1)
				return nil
			}
		}

		// 3. Check if packet survives hops 3 -> 10 to reach Kharej server.
		if hopLimit < hub.serverHop {
			hub.expiredDecoys.Add(1)
			return nil
		}
		// 4. Kharej kernel/NIC rejects corrupted TCP checksums before TCP delivery.
		if !validCsum {
			hub.badSumDropped.Add(1)
			return nil
		}

		select {
		case hub.server.rxCh <- decoded:
		default:
		}
		return nil
	}

	// Server -> Client path.
	if hub.mode == dpiModeSynDropAndPAFilter {
		if len(decoded.Payload) > 0 &&
			decoded.Flags.PSH && decoded.Flags.ACK &&
			!decoded.Flags.FIN && !decoded.Flags.ECE && !decoded.Flags.CWR && !decoded.Flags.URG {
			hub.droppedPA.Add(1)
			return nil
		}
	}
	if !validCsum {
		hub.badSumDropped.Add(1)
		return nil
	}

	hub.mu.Lock()
	dst := hub.clients[decoded.Local]
	hub.mu.Unlock()
	if dst != nil && !dst.closed.Load() {
		select {
		case dst.rxCh <- decoded:
		default:
		}
	}
	return nil
}

func (e *simDPIEndpoint) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-e.rxCh:
		return seg, nil
	case <-e.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (e *simDPIEndpoint) Close() error {
	e.closeOnce.Do(func() {
		e.closed.Store(true)
		close(e.closeCh)
	})
	return nil
}

func verifyBidirectionalExchange(t *testing.T, client, server *StealthPacketConn, serverAddr netip.AddrPort) {
	t.Helper()
	msg := []byte("paqet-ir-v3-desync-payload-0123456789abcdef")
	reply := []byte("kharej-ack-v3-desync-reply-fedcba9876543210")

	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := client.WriteTo(msg, net.UDPAddrFromAddrPort(serverAddr)); err != nil {
		t.Fatalf("client WriteTo: %v", err)
	}
	buf := make([]byte, 2048)
	n, from, err := server.ReadFrom(buf)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("server payload mismatch: got %q want %q", buf[:n], msg)
	}

	if _, err := server.WriteTo(reply, from); err != nil {
		t.Fatalf("server WriteTo: %v", err)
	}
	n2, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n2], reply) {
		t.Fatalf("client reply mismatch: got %q want %q", buf[:n2], reply)
	}
}

// Mode 1: SNI-Inspecting DPI -> prove `none` FAILS while `split_disorder` PUNCHES THROUGH
// (and Auto-Puncher automatically selects `tls13_real` + `split_disorder`).
func TestSimulatedDPI_Mode1_SNIInspect_SplitDisorderPunchesThrough(t *testing.T) {
	const targetSNI = "blocked-sni.example.test"
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	cert, roots := generateWireTestCert(t, targetSNI)

	serverAddr := netip.MustParseAddrPort("203.0.113.10:443")
	clientIP := netip.MustParseAddr("198.51.100.10")
	hub := newSimDPIMiddlebox(dpiModeSNIInspect, serverAddr, targetSNI)

	srvConn, err := NewServerStealthPacketConn(hub.server, ServerConnOptions{
		IfaceMTU:    1500,
		StealthMode: irconfig.StealthModeAuto,
		TLS: tls13.ServerOptions{
			PSK: psk,
			GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return &cert, nil
			},
		},
		HandshakeOpts: tcpstate.HandshakeConnOptions{
			InitialRTO: 40 * time.Millisecond,
			MaxRTO:     120 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}
	defer srvConn.Close()

	baseOpts := ClientConnOptions{
		RemoteAddr: serverAddr,
		IfaceMTU:   1500,
		TLS: tls13.ClientOptions{
			SNI:         targetSNI,
			Fingerprint: "firefox", // Single-segment ClientHello so strategy="none" never accidentally straddles MSS
			PSK:         psk,
			RootCAs:     roots,
		},
		HandshakeOpts: tcpstate.HandshakeConnOptions{
			InitialRTO: 40 * time.Millisecond,
			MaxRTO:     120 * time.Millisecond,
		},
	}

	// 1. Standard `none` MUST FAIL against SNI-Inspecting DPI.
	noneCtx, noneCancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer noneCancel()
	noneOpts := baseOpts
	noneOpts.StealthMode = irconfig.StealthModeTLS13Real
	noneOpts.Desync = desync.Config{Strategy: desync.StrategyNone}
	noneOpts.HandshakeTimeout = 300 * time.Millisecond
	if conn, err := DialStealthPacketConn(noneCtx, hub.newClientTransport(clientIP), noneOpts); err == nil {
		_ = conn.Close()
		t.Fatal("expected strategy=none to FAIL against SNI-Inspecting DPI, but it succeeded")
	}
	if hub.droppedSNI.Load() == 0 {
		t.Fatal("expected SNI-Inspecting DPI to drop at least one plaintext ClientHello")
	}

	// 2. `split_disorder` MUST PUNCH THROUGH (out-of-order ClientHello reassembled by HandshakeConn).
	sdCtx, sdCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sdCancel()
	sdOpts := baseOpts
	sdOpts.StealthMode = irconfig.StealthModeTLS13Real
	sdOpts.Desync = desync.Config{Strategy: desync.StrategySplitDisorder}
	sdConn, err := DialStealthPacketConn(sdCtx, hub.newClientTransport(clientIP), sdOpts)
	if err != nil {
		t.Fatalf("expected split_disorder to punch through SNI DPI, got error: %v", err)
	}
	defer sdConn.Close()
	if sdConn.ActiveDesyncStrategy() != desync.StrategySplitDisorder {
		t.Fatalf("ActiveDesyncStrategy() = %q, want %q", sdConn.ActiveDesyncStrategy(), desync.StrategySplitDisorder)
	}
	verifyBidirectionalExchange(t, sdConn, srvConn, serverAddr)

	// 3. Auto-Puncher (`auto` + `auto`) automatically cascades from Step 1 (none) -> Step 2 (split_disorder).
	autoCtx, autoCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer autoCancel()
	autoOpts := baseOpts
	autoOpts.StealthMode = irconfig.StealthModeAuto
	autoOpts.Desync = desync.Config{Strategy: desync.StrategyAuto}
	autoOpts.AutoTLSHandshakeTimeout = 250 * time.Millisecond
	autoConn, err := DialAutoStealthPacketConn(autoCtx, func() (RawTransport, error) {
		return hub.newClientTransport(clientIP), nil
	}, autoOpts)
	if err != nil {
		t.Fatalf("Auto-Puncher failed under SNI DPI: %v", err)
	}
	defer autoConn.Close()
	if autoConn.ActiveStealthMode() != irconfig.StealthModeTLS13Real ||
		autoConn.ActiveDesyncStrategy() != desync.StrategySplitDisorder {
		t.Fatalf("Auto-Puncher selected (%q, %q), want (%q, %q)",
			autoConn.ActiveStealthMode(), autoConn.ActiveDesyncStrategy(),
			irconfig.StealthModeTLS13Real, desync.StrategySplitDisorder)
	}
	verifyBidirectionalExchange(t, autoConn, srvConn, serverAddr)

	// 4. Also verify Chrome Post-Quantum (>1500B multi-segment ClientHello) punches through with split_disorder!
	chromeCtx, chromeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer chromeCancel()
	chromeOpts := baseOpts
	chromeOpts.StealthMode = irconfig.StealthModeTLS13Real
	chromeOpts.TLS.Fingerprint = "chrome"
	chromeOpts.Desync = desync.Config{Strategy: desync.StrategySplitDisorder}
	chromeConn, err := DialStealthPacketConn(chromeCtx, hub.newClientTransport(clientIP), chromeOpts)
	if err != nil {
		t.Fatalf("Chrome PQ split_disorder failed under SNI DPI: %v", err)
	}
	defer chromeConn.Close()
	verifyBidirectionalExchange(t, chromeConn, srvConn, serverAddr)
}

// Mode 2: Stateful DPI with Hop Limit (DPI at hop 3, server at hop 10) -> prove `none` FAILS,
// while `ttl_poison` (TTL=5 decoy expires before server) AND `badsum` PUNCH THROUGH!
func TestSimulatedDPI_Mode2_StatefulHopLimit_TTLPoisonPunchesThrough(t *testing.T) {
	const targetSNI = "stateful-dpi.example.test"
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	cert, roots := generateWireTestCert(t, targetSNI)

	for _, tc := range []struct {
		name       string
		serverAddr netip.AddrPort
		clientIP   netip.Addr
		poisonMode string
	}{
		{
			name:       "ipv4_ttl5",
			serverAddr: netip.MustParseAddrPort("203.0.113.20:443"),
			clientIP:   netip.MustParseAddr("198.51.100.20"),
			poisonMode: desync.PoisonModeTTL,
		},
		{
			name:       "ipv6_hoplim5",
			serverAddr: netip.MustParseAddrPort("[2001:db8:200::20]:443"),
			clientIP:   netip.MustParseAddr("2001:db8:100::20"),
			poisonMode: desync.PoisonModeTTL,
		},
		{
			name:       "ipv4_badsum",
			serverAddr: netip.MustParseAddrPort("203.0.113.21:443"),
			clientIP:   netip.MustParseAddr("198.51.100.21"),
			poisonMode: desync.PoisonModeBadSum,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := newSimDPIMiddlebox(dpiModeStatefulHopLimit, tc.serverAddr, targetSNI)
			srvConn, err := NewServerStealthPacketConn(hub.server, ServerConnOptions{
				IfaceMTU:    1500,
				StealthMode: irconfig.StealthModeAuto,
				TLS: tls13.ServerOptions{
					PSK: psk,
					GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
						return &cert, nil
					},
				},
				HandshakeOpts: tcpstate.HandshakeConnOptions{
					InitialRTO: 40 * time.Millisecond,
					MaxRTO:     120 * time.Millisecond,
				},
			})
			if err != nil {
				t.Fatalf("NewServerStealthPacketConn: %v", err)
			}
			defer srvConn.Close()

			baseOpts := ClientConnOptions{
				RemoteAddr: tc.serverAddr,
				IfaceMTU:   1500,
				TLS: tls13.ClientOptions{
					SNI:         targetSNI,
					Fingerprint: "firefox", // Single-segment ClientHello so strategy="none" deterministically hits DPI
					PSK:         psk,
					RootCAs:     roots,
				},
				HandshakeOpts: tcpstate.HandshakeConnOptions{
					InitialRTO: 40 * time.Millisecond,
					MaxRTO:     120 * time.Millisecond,
				},
			}

			// 1. Standard `none` MUST FAIL.
			noneCtx, noneCancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer noneCancel()
			noneOpts := baseOpts
			noneOpts.StealthMode = irconfig.StealthModeTLS13Real
			noneOpts.Desync = desync.Config{Strategy: desync.StrategyNone}
			noneOpts.HandshakeTimeout = 250 * time.Millisecond
			if conn, err := DialStealthPacketConn(noneCtx, hub.newClientTransport(tc.clientIP), noneOpts); err == nil {
				_ = conn.Close()
				t.Fatal("expected strategy=none to FAIL against Stateful DPI, but succeeded")
			}

			// 2. `ttl_poison` MUST PUNCH THROUGH.
			tpCtx, tpCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer tpCancel()
			tpOpts := baseOpts
			tpOpts.StealthMode = irconfig.StealthModeTLS13Real
			tpOpts.Desync = desync.Config{
				Strategy:   desync.StrategyTTLPoison,
				PoisonTTL:  5,
				PoisonMode: tc.poisonMode,
			}
			tpConn, err := DialStealthPacketConn(tpCtx, hub.newClientTransport(tc.clientIP), tpOpts)
			if err != nil {
				t.Fatalf("ttl_poison (%s) failed: %v", tc.poisonMode, err)
			}
			defer tpConn.Close()
			if tpConn.ActiveDesyncStrategy() != desync.StrategyTTLPoison {
				t.Fatalf("ActiveDesyncStrategy() = %q, want %q", tpConn.ActiveDesyncStrategy(), desync.StrategyTTLPoison)
			}
			if hub.poisonedHits.Load() == 0 {
				t.Fatal("expected decoy to poison DPI state at hop 3")
			}
			if tc.poisonMode == desync.PoisonModeTTL && hub.expiredDecoys.Load() == 0 {
				t.Fatal("expected TTL=5 decoy to expire before reaching server at hop 10")
			}
			if tc.poisonMode == desync.PoisonModeBadSum && hub.badSumDropped.Load() == 0 {
				t.Fatal("expected badsum decoy to be rejected at server checksum verification")
			}
			verifyBidirectionalExchange(t, tpConn, srvConn, tc.serverAddr)
		})
	}
}

// Mode 3: 100% SYN-Drop + PA-Filter Censor -> prove Auto-Puncher cascades automatically
// to `stateless_psk` + `custom_flags` and exchanges bidirectional data with 0 crashes!
func TestSimulatedDPI_Mode3_SynDropAndPAFilter_AutoPuncherSucceeds(t *testing.T) {
	const targetSNI = "blackout.example.test"
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	cert, roots := generateWireTestCert(t, targetSNI)

	serverAddr := netip.MustParseAddrPort("203.0.113.30:443")
	clientIP := netip.MustParseAddr("198.51.100.30")
	hub := newSimDPIMiddlebox(dpiModeSynDropAndPAFilter, serverAddr, targetSNI)

	srvConn, err := NewServerStealthPacketConn(hub.server, ServerConnOptions{
		IfaceMTU:    1500,
		StealthMode: irconfig.StealthModeAuto,
		TLS: tls13.ServerOptions{
			PSK: psk,
			GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return &cert, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}
	defer srvConn.Close()

	var attempts atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	conn, err := DialAutoStealthPacketConn(ctx, func() (RawTransport, error) {
		attempts.Add(1)
		return hub.newClientTransport(clientIP), nil
	}, ClientConnOptions{
		RemoteAddr:              serverAddr,
		IfaceMTU:                1500,
		StealthMode:             irconfig.StealthModeAuto,
		AutoTLSHandshakeTimeout: 250 * time.Millisecond,
		StatelessRetryInterval:  50 * time.Millisecond,
		HandshakeTimeout:        2 * time.Second,
		TLS: tls13.ClientOptions{
			SNI:         targetSNI,
			Fingerprint: "chrome",
			PSK:         psk,
			RootCAs:     roots,
		},
		HandshakeOpts: tcpstate.HandshakeConnOptions{
			InitialRTO: 50 * time.Millisecond,
			MaxRTO:     100 * time.Millisecond,
		},
		Desync: desync.Config{
			Strategy:     desync.StrategyAuto,
			FlagSchedule: []string{"A", "PA+ECE", "FPA"},
		},
	})
	if err != nil {
		t.Fatalf("Auto-Puncher failed under 100%% SYN-drop + PA-filter: %v", err)
	}
	defer conn.Close()

	if conn.ActiveStealthMode() != irconfig.StealthModeStatelessPSK {
		t.Fatalf("ActiveStealthMode() = %q, want %q", conn.ActiveStealthMode(), irconfig.StealthModeStatelessPSK)
	}
	if conn.ActiveDesyncStrategy() != desync.StrategyCustomFlags {
		t.Fatalf("ActiveDesyncStrategy() = %q, want %q", conn.ActiveDesyncStrategy(), desync.StrategyCustomFlags)
	}
	// Verify fast-skip optimization: Step 1 (SYN failed) -> skips Steps 2 & 3 -> Step 4 (stateless PA dropped) -> Step 5 (stateless custom_flags succeeds) = 3 attempts!
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 cascade attempts (skipping ClientHello-only steps after SYN drop), got %d", got)
	}
	if hub.droppedSYN.Load() == 0 || hub.droppedPA.Load() == 0 {
		t.Fatalf("expected censor to drop both SYN (%d) and PA (%d) packets", hub.droppedSYN.Load(), hub.droppedPA.Load())
	}

	// Send multiple messages to exercise all 3 flags in schedule ("A", "PA+ECE", "FPA"),
	// proving FPA data segments do NOT tear down the flow!
	for i := 0; i < 4; i++ {
		verifyBidirectionalExchange(t, conn, srvConn, serverAddr)
	}
}

// Mode 4: Codec Equivalence & Zero-Alloc Test for CorruptTCPChecksum, custom TTL/HopLim, and ECE/CWR/NS flags.
func TestCodec_CorruptTCPChecksumAndCustomFlags_EquivalenceAndZeroAllocs(t *testing.T) {
	srcMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}
	v4Local := netip.MustParseAddrPort("198.51.100.10:51234")
	v4Remote := netip.MustParseAddrPort("203.0.113.20:443")
	v6Local := netip.MustParseAddrPort("[2001:db8:100::1]:54321")
	v6Remote := netip.MustParseAddrPort("[2001:db8:200::2]:443")
	payload := desync.BuildDecoyClientHello("www.example.org")

	cases := []struct {
		name           string
		seg            tcpstate.Segment
		wantValidCsum  bool
		wantTTLOrHop   uint8
	}{
		{
			name: "ipv4_real_valid_csum",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0x1001, IPv4TTL: 64, IPv4DF: true,
				Seq: 1000, Ack: 2000, Window: 49152,
				Flags:   tcpstate.TCPFlags{PSH: true, ACK: true},
				HasTS:   true, TSVal: 111, TSEcr: 222,
				Payload: payload,
			},
			wantValidCsum: true,
			wantTTLOrHop:  64,
		},
		{
			name: "ipv4_decoy_badsum_low_ttl",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0x1002, IPv4TTL: 5, IPv4DF: true,
				Seq: 1000, Ack: 2000, Window: 49152,
				Flags:              tcpstate.TCPFlags{PSH: true, ACK: true},
				HasTS:              true, TSVal: 111, TSEcr: 222,
				CorruptTCPChecksum: true,
				Payload:            payload,
			},
			wantValidCsum: false,
			wantTTLOrHop:  5,
		},
		{
			name: "ipv6_decoy_badsum_low_hoplim",
			seg: tcpstate.Segment{
				Local: v6Local, Remote: v6Remote,
				IPv6HopLim: 5, IPv6Flow: 0x12345,
				Seq: 3000, Ack: 4000, Window: 49152,
				Flags:              tcpstate.TCPFlags{PSH: true, ACK: true},
				HasTS:              true, TSVal: 333, TSEcr: 444,
				CorruptTCPChecksum: true,
				Payload:            payload,
			},
			wantValidCsum: false,
			wantTTLOrHop:  5,
		},
		{
			name: "ipv4_custom_flags_pa_ece",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0x1003, IPv4TTL: 64, IPv4DF: true,
				Seq: 5000, Ack: 6000, Window: 49152,
				Flags:   tcpstate.TCPFlags{PSH: true, ACK: true, ECE: true},
				HasTS:   true, TSVal: 555, TSEcr: 666,
				Payload: payload,
			},
			wantValidCsum: true,
			wantTTLOrHop:  64,
		},
	}

	gBuf := gopacket.NewSerializeBuffer()
	fastDst := make([]byte, 2048)
	payloadBuf := make([]byte, 2048)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantFrame, err := EncodeEthernetSegment(gBuf, srcMAC, dstMAC, tc.seg)
			if err != nil {
				t.Fatalf("EncodeEthernetSegment: %v", err)
			}
			want := append([]byte(nil), wantFrame...)

			got, err := EncodeSegmentInto(fastDst, srcMAC, dstMAC, tc.seg)
			if err != nil {
				t.Fatalf("EncodeSegmentInto: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("fast codec != gopacket codec:\n got: %x\nwant: %x", got, want)
			}

			if gotValid := VerifyTCPChecksum(got); gotValid != tc.wantValidCsum {
				t.Fatalf("VerifyTCPChecksum = %v, want %v", gotValid, tc.wantValidCsum)
			}

			dec, err := DecodeSegment(got, payloadBuf)
			if err != nil {
				t.Fatalf("DecodeSegment: %v", err)
			}
			if dec.Flags != tc.seg.Flags {
				t.Fatalf("decoded flags = %+v, want %+v", dec.Flags, tc.seg.Flags)
			}
			if tc.seg.Local.Addr().Is6() {
				if dec.IPv6HopLim != tc.wantTTLOrHop {
					t.Fatalf("IPv6HopLim = %d, want %d", dec.IPv6HopLim, tc.wantTTLOrHop)
				}
			} else {
				if dec.IPv4TTL != tc.wantTTLOrHop {
					t.Fatalf("IPv4TTL = %d, want %d", dec.IPv4TTL, tc.wantTTLOrHop)
				}
			}

			// Verify 0 allocs/op preserved!
			allocs := testing.AllocsPerRun(100, func() {
				frame, encErr := EncodeSegmentInto(fastDst, srcMAC, dstMAC, tc.seg)
				if encErr != nil {
					t.Fatal(encErr)
				}
				_ = VerifyTCPChecksum(frame)
			})
			if allocs != 0 {
				t.Fatalf("EncodeSegmentInto + VerifyTCPChecksum allocated %.1f allocs/op, want 0", allocs)
			}
		})
	}
}
