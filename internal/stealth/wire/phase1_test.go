package wire

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/record"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
)

func TestPacer_RateBurstAccuracyAndZeroIdleGoroutines(t *testing.T) {
	runtime.GC()
	beforeG := runtime.NumGoroutine()

	p := NewPacer(PacerOptions{
		Enabled:         true,
		Profile:         irconfig.ProfileBalanced,
		MaxRateMbps:     20.0,
		InitialRateMbps: 20.0, // 2.5 MB/s
		BurstMSS:        4,
		MSS:             1000, // burst = 4000 bytes
	})

	// Pacer MUST spawn zero background goroutines (Zero-Idle-Chatter invariant).
	if afterG := runtime.NumGoroutine(); afterG > beforeG {
		t.Fatalf("pacer spawned unexpected background goroutines: before=%d after=%d", beforeG, afterG)
	}

	ctx := context.Background()
	// Initial 4-packet burst (4000 bytes) must pass immediately without sleeping.
	startBurst := time.Now()
	for i := 0; i < 4; i++ {
		if err := p.Pace(ctx, 1000); err != nil {
			t.Fatalf("burst Pace(%d): %v", i, err)
		}
	}
	if elapsed := time.Since(startBurst); elapsed > 20*time.Millisecond {
		t.Fatalf("initial bounded burst took too long: %s", elapsed)
	}

	// Next 50 packets (50 KB at 2.5 MB/s = 20ms) should pace smoothly near 20ms.
	startSustained := time.Now()
	for i := 0; i < 50; i++ {
		if err := p.Pace(ctx, 1000); err != nil {
			t.Fatalf("sustained Pace(%d): %v", i, err)
		}
	}
	elapsed := time.Since(startSustained)
	// Expected ~20ms; allow generous CI scheduling tolerance [12ms, 120ms].
	if elapsed < 12*time.Millisecond || elapsed > 120*time.Millisecond {
		t.Fatalf("paced 50KB at 20 Mbps took %s (expected ~20ms)", elapsed)
	}

	if st := p.Stats(); st.PacedPackets != 54 {
		t.Fatalf("expected 54 paced packets, got %d", st.PacedPackets)
	}
	if afterG := runtime.NumGoroutine(); afterG > beforeG {
		t.Fatalf("pacer leaked goroutines after pacing: before=%d after=%d", beforeG, afterG)
	}
}

func TestPacer_RescueAndStatelessHighLossSurvivalFloor(t *testing.T) {
	now := time.Now()
	fakeNow := func() time.Time { return now }

	t.Run("rescue_profile_never_drops_below_survival_floor", func(t *testing.T) {
		p := NewPacer(PacerOptions{
			Enabled:         true,
			Profile:         irconfig.ProfileRescue,
			StealthMode:     irconfig.StealthModeStatelessPSK,
			InitialRateMbps: 20.0,
			MinSurvivalMbps: 6.0,
			Now:             fakeNow,
		})
		// Simulate 20% packet loss + inflated RTT for 15 consecutive windows.
		for w := 0; w < 15; w++ {
			p.ObserveRTT(90 * time.Millisecond)
			p.ObserveRTT(250 * time.Millisecond)
			p.ObserveLoss(20, 100)
			now = now.Add(250 * time.Millisecond)
			p.ObserveDelivery(20_000)
		}
		rate := p.CurrentRateMbps()
		if rate < 5.99 {
			t.Fatalf("rescue pacer collapsed below 6.0 Mbps survival floor: got %.2f Mbps", rate)
		}
		if !p.Stats().FloorActive {
			t.Fatal("expected rescue survival floor to be active")
		}
	})

	t.Run("stateless_psk_high_loss_enforces_survival_floor", func(t *testing.T) {
		p := NewPacer(PacerOptions{
			Enabled:         true,
			Profile:         irconfig.ProfileBalanced,
			StealthMode:     irconfig.StealthModeStatelessPSK,
			InitialRateMbps: 15.0,
			MinSurvivalMbps: 4.5,
			Now:             fakeNow,
		})
		// Simulate 20% DPI drop (>= 10% threshold) in stateless_psk.
		for w := 0; w < 15; w++ {
			p.ObserveRTT(90 * time.Millisecond)
			p.ObserveRTT(220 * time.Millisecond)
			p.ObserveLoss(20, 100)
			now = now.Add(250 * time.Millisecond)
			p.ObserveDelivery(10_000)
		}
		rate := p.CurrentRateMbps()
		if rate < 4.49 {
			t.Fatalf("stateless_psk high-loss pacer collapsed below 4.5 Mbps floor: got %.2f Mbps", rate)
		}
		if !p.Stats().FloorActive {
			t.Fatal("expected stateless_psk high-loss survival floor to be active")
		}
	})
}

func TestPLPMTUD_RescueDisabledAndCleanStepUpAndBlackholeSnapBack(t *testing.T) {
	t.Run("rescue_disables_step_up", func(t *testing.T) {
		pm := NewPLPMTUD(PLPMTUDOptions{
			Enabled:        true,
			Profile:        irconfig.ProfileRescue,
			IsIPv6:         true,
			BasePayloadMTU: 1200,
			MaxWireMSS:     1428,
		})
		if pm.Enabled() || pm.State() != PLPMTUDDisabled {
			t.Fatalf("expected PLPMTUD disabled in rescue profile, enabled=%v state=%s", pm.Enabled(), pm.State())
		}
		for i := 0; i < 20; i++ {
			if _, ok := pm.OnPacketSent(1224, false); ok {
				t.Fatal("rescue profile must never emit MTU probes")
			}
		}
		if pm.CurrentPayloadMTU() != 1200 {
			t.Fatalf("expected locked base MTU 1200, got %d", pm.CurrentPayloadMTU())
		}
	})

	t.Run("ipv6_clean_step_up_and_blackhole_snapback", func(t *testing.T) {
		now := time.Now()
		var updates []int
		pm := NewPLPMTUD(PLPMTUDOptions{
			Enabled:          true,
			Profile:          irconfig.ProfileBalanced,
			IsIPv6:           true,
			BasePayloadMTU:   1200,
			MaxWireMSS:       1428,
			ProbeTimeout:     200 * time.Millisecond,
			BlackholeTimeout: 450 * time.Millisecond,
			CooldownDuration: 10 * time.Second,
			MinActivePkts:    2,
			Now:              func() time.Time { return now },
			OnMTUChange:      func(m int) { updates = append(updates, m) },
		})

		// Zero idle probes before traffic starts.
		if _, ok := pm.CheckTimeout(); ok {
			t.Fatal("expected 0 probes when idle before traffic")
		}

		// Step up through 1280 -> 1360 -> 1420 upon explicit FlagProbeAck.
		wantWireSteps := []int{1280, 1360, 1420}
		for idx, wantWire := range wantWireSteps {
			var req ProbeRequest
			var ok bool
			for k := 0; k < 4 && !ok; k++ {
				req, ok = pm.OnPacketSent(pm.CurrentWireSize(), false)
			}
			if !ok {
				t.Fatalf("step %d: expected probe request", idx)
			}
			if req.TargetWireSize != wantWire {
				t.Fatalf("step %d: got probe target %d, want %d", idx, req.TargetWireSize, wantWire)
			}
			// MTU must NOT rise before explicit FlagProbeAck!
			if pm.CurrentWireSize() >= wantWire {
				t.Fatalf("step %d: MTU raised prematurely before FlagProbeAck", idx)
			}
			raised, newMTU := pm.OnProbeAck(req.ProbeID, req.TargetWireSize)
			if !raised || newMTU != wantWire-record.TotalOverhead {
				t.Fatalf("step %d: expected raise to %d, got raised=%v mtu=%d", idx, wantWire-record.TotalOverhead, raised, newMTU)
			}
		}

		if pm.CurrentPayloadMTU() != 1420-record.TotalOverhead || pm.State() != PLPMTUDSearchComplete {
			t.Fatalf("expected SearchComplete at %d, got state=%s mtu=%d", 1420-record.TotalOverhead, pm.State(), pm.CurrentPayloadMTU())
		}

		// Simulate sudden path blackhole dropping packets > 1250B!
		bhStart := now
		for i := 0; i < 6; i++ {
			now = now.Add(100 * time.Millisecond)
			pm.OnPacketSent(1420, i >= 2)
		}
		if pm.CurrentPayloadMTU() != 1200 {
			t.Fatalf("expected blackhole snap-back to base MTU 1200, still at %d (state=%s)", pm.CurrentPayloadMTU(), pm.State())
		}
		snapLatency := now.Sub(bhStart)
		if snapLatency >= time.Second {
			t.Fatalf("blackhole snap-back took %s (must be < 1s)", snapLatency)
		}
		if pm.SnapBacks() != 1 || pm.State() != PLPMTUDCooldown {
			t.Fatalf("expected 1 snap-back in Cooldown state, got snapBacks=%d state=%s", pm.SnapBacks(), pm.State())
		}
		if len(updates) != 4 || updates[3] != 1200 {
			t.Fatalf("unexpected MTU update callback sequence: %v", updates)
		}
	})
}

// blackholeWireHub wraps a simulated in-memory wire allowing dynamic size-based packet drops.
type blackholeWireHub struct {
	dropAbovePayload atomic.Int32 // 0 => disabled; >0 => drop Data Mode segments with len(Payload) > N
	clientAddr       netip.AddrPort
	serverAddr       netip.AddrPort
	c2s              chan tcpstate.Segment
	s2c              chan tcpstate.Segment
	closed           atomic.Bool
	closeCh          chan struct{}
	closeOnce        sync.Once
}

func newBlackholeWireHub(clientAddr, serverAddr netip.AddrPort) *blackholeWireHub {
	return &blackholeWireHub{
		clientAddr: clientAddr,
		serverAddr: serverAddr,
		c2s:        make(chan tcpstate.Segment, 1024),
		s2c:        make(chan tcpstate.Segment, 1024),
		closeCh:    make(chan struct{}),
	}
}

func (h *blackholeWireHub) close() {
	h.closeOnce.Do(func() {
		h.closed.Store(true)
		close(h.closeCh)
	})
}

type bhEndpoint struct {
	hub      *blackholeWireHub
	local    netip.AddrPort
	tx       chan tcpstate.Segment
	rx       chan tcpstate.Segment
	isClient bool
}

func (e *bhEndpoint) Send(seg tcpstate.Segment) error {
	if e.hub.closed.Load() {
		return tcpstate.ErrClosed
	}
	limit := int(e.hub.dropAbovePayload.Load())
	if limit > 0 && len(seg.Payload) > limit && len(seg.Payload) >= 5 && seg.Payload[0] == 0x17 {
		// Simulated middlebox MTU blackhole silently drops oversized packets!
		return nil
	}
	cp := seg.Clone()
	cp.Local, cp.Remote = cp.Remote, cp.Local
	select {
	case e.tx <- cp:
		return nil
	case <-e.hub.closeCh:
		return tcpstate.ErrClosed
	}
}

func (e *bhEndpoint) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-e.rx:
		return seg, nil
	case <-e.hub.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (e *bhEndpoint) LocalAddr() netip.AddrPort { return e.local }
func (e *bhEndpoint) Close() error              { return nil }

func TestWire_PLPMTUD_LiveStepUpAndBlackholeRecoveryUnder1s(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)

	clientAP := netip.MustParseAddrPort("[2001:db8:1::10]:45100")
	serverAP := netip.MustParseAddrPort("[2001:db8:2::20]:443")
	hub := newBlackholeWireHub(clientAP, serverAP)
	defer hub.close()

	cliTr := &bhEndpoint{hub: hub, local: clientAP, tx: hub.c2s, rx: hub.s2c, isClient: true}
	srvTr := &bhEndpoint{hub: hub, local: serverAP, tx: hub.s2c, rx: hub.c2s}

	srvConn, err := NewServerStealthPacketConn(srvTr, ServerConnOptions{
		IfaceMTU:    1500,
		BaseMTUIPv6: 1200,
		StealthMode: irconfig.StealthModeStatelessPSK,
		TLS: tls13.ServerOptions{
			PSK:    psk,
			Cipher: irconfig.CipherAES128GCM,
		},
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}
	defer srvConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var mu sync.Mutex
	var mtuEvents []int
	cliConn, err := DialStealthPacketConn(ctx, cliTr, ClientConnOptions{
		RemoteAddr:  serverAP,
		IfaceMTU:    1500,
		BaseMTUIPv6: 1200,
		StealthMode: irconfig.StealthModeStatelessPSK,
		TLS: tls13.ClientOptions{
			PSK:    psk,
			Cipher: irconfig.CipherAES128GCM,
		},
		PLPMTUD: PLPMTUDOptions{
			Enabled:          true,
			Profile:          irconfig.ProfileBalanced,
			ProbeTimeout:     150 * time.Millisecond,
			BlackholeTimeout: 400 * time.Millisecond,
			CooldownDuration: 30 * time.Second,
			MinActivePkts:    2,
		},
	})
	if err != nil {
		t.Fatalf("DialStealthPacketConn: %v", err)
	}
	defer cliConn.Close()

	cliConn.SetMTUChangeHandler(func(_ netip.AddrPort, newMTU int) {
		mu.Lock()
		mtuEvents = append(mtuEvents, newMTU)
		mu.Unlock()
	})

	if cliConn.ActiveCipher() != record.CipherAES128GCM || srvConn.ActiveCipher() != record.CipherAES128GCM {
		t.Fatalf("expected AES-128-GCM on both ends, got cli=%q srv=%q", cliConn.ActiveCipher(), srvConn.ActiveCipher())
	}

	// Start server echo drain so server stays responsive.
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := srvConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = srvConn.WriteTo(buf[:n], addr)
		}
	}()

	// Initial MTU must start at safe base 1200.
	if got := cliConn.MaxKCPPayload(serverAP); got != 1200 {
		t.Fatalf("expected initial IPv6 MaxKCPPayload=1200, got %d", got)
	}

	// Drive active traffic on clean link until PLPMTUD steps up to 1396 (1420 - 24).
	srvUDP := netip.AddrPortFrom(serverAP.Addr(), serverAP.Port())
	dstAddr := tcpstate.FlowKey{Remote: srvUDP}.RemoteUDPAddr()
	smallMsg := bytes.Repeat([]byte{0x33}, 128)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, _ = cliConn.WriteTo(smallMsg, dstAddr)
		if cliConn.MaxKCPPayload(serverAP) == 1420-record.TotalOverhead {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := cliConn.MaxKCPPayload(serverAP); got != 1420-record.TotalOverhead {
		t.Fatalf("expected PLPMTUD step-up to %d on clean link, got %d", 1420-record.TotalOverhead, got)
	}

	// Now activate a simulated middlebox MTU blackhole dropping all packets > 1250B!
	bhStart := time.Now()
	hub.dropAbovePayload.Store(1250)

	largeMsg := bytes.Repeat([]byte{0x44}, 1350) // wireLen = 1374 > 1250 -> dropped!
	snapDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(snapDeadline) {
		_, _ = cliConn.WriteTo(largeMsg, dstAddr)
		if cliConn.MaxKCPPayload(serverAP) == 1200 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	snapElapsed := time.Since(bhStart)
	if got := cliConn.MaxKCPPayload(serverAP); got != 1200 {
		t.Fatalf("expected PLPMTUD blackhole snap-back to 1200, got %d", got)
	}
	if snapElapsed >= time.Second {
		t.Fatalf("PLPMTUD blackhole snap-back took %s (must be < 1s)", snapElapsed)
	}
	t.Logf("PLPMTUD live blackhole (>1250B) snap-back time: %s", snapElapsed)

	// Verify base-MTU packet passes immediately after snap-back!
	baseMsg := bytes.Repeat([]byte{0x55}, 1180) // wireLen = 1204 <= 1250 -> passes!
	if _, err := cliConn.WriteTo(baseMsg, dstAddr); err != nil {
		t.Fatalf("WriteTo after snap-back: %v", err)
	}
	_ = cliConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	rxBuf := make([]byte, 2048)
	matched := false
	for i := 0; i < 64; i++ {
		n, _, err := cliConn.ReadFrom(rxBuf)
		if err != nil {
			break
		}
		if bytes.Equal(rxBuf[:n], baseMsg) {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatal("expected base-MTU packet to traverse link cleanly after PLPMTUD snap-back")
	}
}

func TestWire_AES128GCM_And_DatagramBypass_BothModes(t *testing.T) {
	cert, pool := generateWireTestCert(t, "wire-phase1.example.com")
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)

	modes := []string{irconfig.StealthModeTLS13Real, irconfig.StealthModeStatelessPSK}
	ciphers := []string{irconfig.CipherAES128GCM, irconfig.CipherChaCha20Poly1305}

	for _, mode := range modes {
		for _, cipherName := range ciphers {
			t.Run(mode+"_"+cipherName, func(t *testing.T) {
				clientAP := netip.MustParseAddrPort("198.51.100.10:45200")
				serverAP := netip.MustParseAddrPort("203.0.113.20:443")
				hub := newBlackholeWireHub(clientAP, serverAP)
				defer hub.close()

				cliTr := &bhEndpoint{hub: hub, local: clientAP, tx: hub.c2s, rx: hub.s2c, isClient: true}
				srvTr := &bhEndpoint{hub: hub, local: serverAP, tx: hub.s2c, rx: hub.c2s}

				srvConn, err := NewServerStealthPacketConn(srvTr, ServerConnOptions{
					IfaceMTU:    1500,
					StealthMode: mode,
					TLS: tls13.ServerOptions{
						PSK:            psk,
						Cipher:         cipherName,
						GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
					},
				})
				if err != nil {
					t.Fatalf("NewServerStealthPacketConn: %v", err)
				}
				defer srvConn.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()

				cliConn, err := DialStealthPacketConn(ctx, cliTr, ClientConnOptions{
					RemoteAddr:  serverAP,
					IfaceMTU:    1500,
					StealthMode: mode,
					TLS: tls13.ClientOptions{
						SNI:         "wire-phase1.example.com",
						Fingerprint: "chrome",
						Cipher:      cipherName,
						PSK:         psk,
						RootCAs:     pool,
					},
				})
				if err != nil {
					t.Fatalf("DialStealthPacketConn: %v", err)
				}
				defer cliConn.Close()

				if cliConn.ActiveCipher() != cipherName || srvConn.ActiveCipher() != cipherName {
					t.Fatalf("cipher mismatch: cli=%q srv=%q want=%q", cliConn.ActiveCipher(), srvConn.ActiveCipher(), cipherName)
				}

				dstAddr := tcpstate.FlowKey{Remote: serverAP}.RemoteUDPAddr()
				want := []byte("direct-unreliable-datagram-bypass-payload")
				if _, err := cliConn.WriteDatagramTo(want, dstAddr); err != nil {
					t.Fatalf("WriteDatagramTo: %v", err)
				}

				got, from, err := srvConn.ReadDatagramFrom(ctx)
				if err != nil {
					t.Fatalf("ReadDatagramFrom: %v", err)
				}
				if from != clientAP || !bytes.Equal(got, want) {
					t.Fatalf("datagram mismatch: from=%s got=%q want=%q", from, got, want)
				}

				// Server reply via FlagDatagram bypass back to client.
				reply := []byte("server-unreliable-datagram-reply")
				if _, err := srvConn.WriteDatagramTo(reply, tcpstate.FlowKey{Remote: clientAP}.RemoteUDPAddr()); err != nil {
					t.Fatalf("server WriteDatagramTo: %v", err)
				}
				gotReply, fromSrv, err := cliConn.ReadDatagramFrom(ctx)
				if err != nil {
					t.Fatalf("client ReadDatagramFrom: %v", err)
				}
				if fromSrv != serverAP || !bytes.Equal(gotReply, reply) {
					t.Fatalf("reply mismatch: from=%s got=%q want=%q", fromSrv, gotReply, reply)
				}

				if ws := cliConn.WireStats(); ws.UDPBypassPackets != 2 {
					t.Fatalf("expected 2 UDP bypass packets on client, got %d", ws.UDPBypassPackets)
				}
			})
		}
	}
}
