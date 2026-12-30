package pool

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
)

type stubMaxPayloadConn struct {
	net.PacketConn
	maxPayload int
}

func (s *stubMaxPayloadConn) MaxKCPPayload(_ netip.AddrPort) int {
	return s.maxPayload
}

func TestComputeKCPMTU_SyncAndPaddingHeadroom(t *testing.T) {
	v4Remote := netip.MustParseAddrPort("203.0.113.10:443")
	v6Remote := netip.MustParseAddrPort("[2001:db8::10]:443")

	// 1. Wire MaxKCPPayload = 1424 (IPv4 1500 MTU), pad_min_bytes = 32 -> headroom ceiling = 1392.
	// Configured mtu_ipv4 = 1320 (< 1392) -> picks 1320.
	cfg := &irconfig.Config{
		Network: irconfig.NetworkConfig{
			MTUIPv4: 1320,
			MTUIPv6: 1200,
		},
		Stealth: irconfig.StealthConfig{
			InitialPadPackets: irconfig.IntPtr(8),
			PadMinBytes:       32,
			PadMaxBytes:       128,
		},
	}
	conn4 := &stubMaxPayloadConn{maxPayload: 1424}
	if got := ComputeKCPMTU(cfg, conn4, v4Remote, 1500); got != 1320 {
		t.Fatalf("IPv4 default MTU: got %d want 1320", got)
	}

	// 2. Configured mtu_ipv4 = 1450 (> 1392) -> clamped to wireMax - padMinBytes = 1392!
	cfgHigh := *cfg
	cfgHigh.Network.MTUIPv4 = 1450
	if got := ComputeKCPMTU(&cfgHigh, conn4, v4Remote, 1500); got != 1392 {
		t.Fatalf("IPv4 clamped with pad headroom: got %d want 1392", got)
	}

	// 3. When initial_pad_packets == 0, pad_min_bytes headroom is NOT subtracted:
	// configured 1450 -> clamped strictly to wireMax = 1424.
	cfgNoPad := cfgHigh
	cfgNoPad.Stealth.InitialPadPackets = irconfig.IntPtr(0)
	if got := ComputeKCPMTU(&cfgNoPad, conn4, v4Remote, 1500); got != 1424 {
		t.Fatalf("IPv4 clamped without pad: got %d want 1424", got)
	}

	// 4. IPv6 with 1500 iface MTU fallback (when MaxKCPPayload == 0):
	// effMSS = 1500 - 40 - 20 - 12 = 1428; wireMax = 1428 - 24 = 1404; minus 64B padMin = 1340.
	cfgV6 := *cfg
	cfgV6.Network.MTUIPv6 = 1420
	cfgV6.Stealth.PadMinBytes = 64
	connZero := &stubMaxPayloadConn{maxPayload: 0}
	if got := ComputeKCPMTU(&cfgV6, connZero, v6Remote, 1500); got != 1340 {
		t.Fatalf("IPv6 fallback MTU with 64B pad headroom: got %d want 1340", got)
	}
}

func TestBuildSmuxConfig_ZeroChatterDisablesKeepalive(t *testing.T) {
	cfg := &irconfig.Config{
		Stealth: irconfig.StealthConfig{
			Idle: irconfig.IdleConfig{
				ZeroChatter:  irconfig.BoolPtr(true),
				KeepaliveMin: irconfig.D(15 * time.Second),
			},
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileBalanced,
		},
	}
	params, err := cfg.Transport.ResolveKCPParams()
	if err != nil {
		t.Fatal(err)
	}
	sc := BuildSmuxConfig(cfg, params)
	if sc.Version != 2 || sc.MaxFrameSize != 65535 || !sc.KeepAliveDisabled {
		t.Fatalf("unexpected zero-chatter smux config: %+v", sc)
	}
	if err := smux.VerifyConfig(sc); err != nil {
		t.Fatalf("smux.VerifyConfig failed: %v", err)
	}
	if sc.MaxReceiveBuffer != params.SmuxBuf || sc.MaxStreamBuffer != params.StreamBuf {
		t.Fatalf("expected smux buffers (%d, %d), got (%d, %d)",
			params.SmuxBuf, params.StreamBuf, sc.MaxReceiveBuffer, sc.MaxStreamBuffer)
	}

	// Verify all named profiles cleanly propagate SmuxBuf and StreamBuf into smux.Config.
	for _, prof := range []string{
		irconfig.ProfileEco,
		irconfig.ProfileBalanced,
		irconfig.ProfileThroughput,
		irconfig.ProfileGaming,
		irconfig.ProfileRescue,
	} {
		p, err := (irconfig.TransportConfig{Profile: prof}).ResolveKCPParams()
		if err != nil {
			t.Fatalf("ResolveKCPParams(%s): %v", prof, err)
		}
		psc := BuildSmuxConfig(cfg, p)
		if psc.MaxReceiveBuffer != p.SmuxBuf || psc.MaxStreamBuffer != p.StreamBuf {
			t.Fatalf("profile %s: got smux=(%d,%d) want (%d,%d)",
				prof, psc.MaxReceiveBuffer, psc.MaxStreamBuffer, p.SmuxBuf, p.StreamBuf)
		}
		if err := smux.VerifyConfig(psc); err != nil {
			t.Fatalf("profile %s smux.VerifyConfig failed: %v", prof, err)
		}
	}

	// Unset buffer fields fall back to BDP-safe defaults (>= 1MiB stream, >= 4MiB session).
	scDefault := BuildSmuxConfig(cfg, irconfig.KCPParams{})
	if scDefault.MaxReceiveBuffer != defaultSmuxBuf || scDefault.MaxStreamBuffer != defaultStreamBuf {
		t.Fatalf("unexpected fallback smux buffers: got (%d,%d) want (%d,%d)",
			scDefault.MaxReceiveBuffer, scDefault.MaxStreamBuffer, defaultSmuxBuf, defaultStreamBuf)
	}
	if err := smux.VerifyConfig(scDefault); err != nil {
		t.Fatalf("fallback smux.VerifyConfig failed: %v", err)
	}

	// With zero_chatter == false and StreamBuf > SmuxBuf, VerifyConfig must still pass.
	cfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(false)
	params.SmuxBuf = 64 * 1024
	params.StreamBuf = 128 * 1024
	sc2 := BuildSmuxConfig(cfg, params)
	if sc2.KeepAliveDisabled {
		t.Fatalf("expected KeepAliveDisabled=false when zero_chatter=false")
	}
	if sc2.MaxStreamBuffer != 128*1024 || sc2.MaxReceiveBuffer != 128*1024 {
		t.Fatalf("expected MaxReceiveBuffer clamped up to MaxStreamBuffer (128KiB), got (%d, %d)",
			sc2.MaxReceiveBuffer, sc2.MaxStreamBuffer)
	}
	if err := smux.VerifyConfig(sc2); err != nil {
		t.Fatalf("smux.VerifyConfig failed with clamped buffers: %v", err)
	}
}

func TestHalfCloseStream_TrailingBytesOverSmux(t *testing.T) {
	// Pair two real smux v2 sessions over an in-memory net.Pipe to prove
	// halfCloseStream preserves trailing response bytes after client CloseWrite()
	// where raw smux.Stream.Close() would have destroyed both directions.
	cPipe, sPipe := net.Pipe()
	defer cPipe.Close()
	defer sPipe.Close()

	sc := smux.DefaultConfig()
	sc.Version = 2
	sc.KeepAliveDisabled = true

	clientMux, err := smux.Client(cPipe, sc)
	if err != nil {
		t.Fatal(err)
	}
	defer clientMux.Close()

	serverMux, err := smux.Server(sPipe, sc)
	if err != nil {
		t.Fatal(err)
	}
	defer serverMux.Close()

	var clientClosedCount, serverClosedCount atomic.Int32

	reqPayload := make([]byte, 48*1024+137) // > 32KiB chunk boundary
	respPayload := make([]byte, 128*1024+73)
	_, _ = rand.Read(reqPayload)
	_, _ = rand.Read(respPayload)
	wantReqHash := sha256.Sum256(reqPayload)
	wantRespHash := sha256.Sum256(respPayload)

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		raw, err := serverMux.AcceptStream()
		if err != nil {
			errCh <- err
			return
		}
		srv := newHalfCloseStream(raw, func() { serverClosedCount.Add(1) })
		defer srv.Close()

		// Read until client's CloseWrite() EOF!
		gotReq, err := io.ReadAll(srv)
		if err != nil {
			errCh <- err
			return
		}
		if sha256.Sum256(gotReq) != wantReqHash {
			errCh <- io.ErrUnexpectedEOF
			return
		}

		// Write full 128 KiB trailing response AFTER client already called CloseWrite()!
		if _, err := srv.Write(respPayload); err != nil {
			errCh <- err
			return
		}
		if err := srv.CloseWrite(); err != nil {
			errCh <- err
			return
		}
		// Second CloseWrite must be idempotent.
		if err := srv.CloseWrite(); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	rawClient, err := clientMux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	cli := newHalfCloseStream(rawClient, func() { clientClosedCount.Add(1) })
	defer cli.Close()

	if _, err := cli.Write(reqPayload); err != nil {
		t.Fatalf("client Write: %v", err)
	}
	if err := cli.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	// Writing after CloseWrite must fail with net.ErrClosed.
	if _, err := cli.Write([]byte("after-fin")); err == nil {
		t.Fatalf("expected error writing after CloseWrite")
	}

	// Read in small awkward chunks (777 bytes) to exercise partial-frame resumption.
	var gotResp bytes.Buffer
	buf := make([]byte, 777)
	for {
		n, err := cli.Read(buf)
		if n > 0 {
			gotResp.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("client Read trailing response: %v", err)
		}
	}
	if sha256.Sum256(gotResp.Bytes()) != wantRespHash {
		t.Fatalf("trailing response hash mismatch: got %d bytes want %d", gotResp.Len(), len(respPayload))
	}

	wg.Wait()
	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}

	_ = cli.Close()
	if clientClosedCount.Load() != 1 {
		t.Fatalf("expected client onClose called exactly once, got %d", clientClosedCount.Load())
	}
	if serverClosedCount.Load() != 1 {
		t.Fatalf("expected server onClose called exactly once, got %d", serverClosedCount.Load())
	}
}

func TestRandomIPv6InCIDR(t *testing.T) {
	// Invalid inputs must fail.
	if _, err := RandomIPv6InCIDR(netip.MustParsePrefix("192.0.2.0/24")); err == nil {
		t.Fatalf("expected error for IPv4 prefix")
	}
	if _, err := RandomIPv6InCIDR(netip.Prefix{}); err == nil {
		t.Fatalf("expected error for invalid prefix")
	}

	// /64 sampling: verify containment, no ::0, no ::1, no reserved anycast tail, and randomness.
	pfx64 := netip.MustParsePrefix("2001:db8:cafe:beef::/64")
	zero64 := netip.MustParseAddr("2001:db8:cafe:beef::")
	one64 := netip.MustParseAddr("2001:db8:cafe:beef::1")
	seen := make(map[netip.Addr]struct{}, 500)
	for i := 0; i < 500; i++ {
		addr, err := RandomIPv6InCIDR(pfx64)
		if err != nil {
			t.Fatalf("RandomIPv6InCIDR(/64): %v", err)
		}
		if !pfx64.Contains(addr) {
			t.Fatalf("addr %s outside %s", addr, pfx64)
		}
		if addr == zero64 || addr == one64 {
			t.Fatalf("sampled reserved low address %s", addr)
		}
		seen[addr] = struct{}{}
	}
	if len(seen) < 495 {
		t.Fatalf("expected high entropy in /64, got only %d unique of 500", len(seen))
	}

	// /126 sampling (only 4 addresses: ::0, ::1, ::2, ::3 -> must ONLY ever emit ::2 or ::3).
	pfx126 := netip.MustParsePrefix("2001:db8::/126")
	zero126 := netip.MustParseAddr("2001:db8::")
	one126 := netip.MustParseAddr("2001:db8::1")
	for i := 0; i < 100; i++ {
		addr, err := RandomIPv6InCIDR(pfx126)
		if err != nil {
			t.Fatalf("RandomIPv6InCIDR(/126): %v", err)
		}
		if !pfx126.Contains(addr) || addr == zero126 || addr == one126 {
			t.Fatalf("invalid /126 sample %s", addr)
		}
	}

	// /127 and /128 edge cases.
	a127, err := RandomIPv6InCIDR(netip.MustParsePrefix("2001:db8::10/127"))
	if err != nil || a127 != netip.MustParseAddr("2001:db8::11") {
		t.Fatalf("unexpected /127 result: %s err=%v", a127, err)
	}
	a128, err := RandomIPv6InCIDR(netip.MustParsePrefix("2001:db8::42/128"))
	if err != nil || a128 != netip.MustParseAddr("2001:db8::42") {
		t.Fatalf("unexpected /128 result: %s err=%v", a128, err)
	}
}

type mockSnapshotUpdater struct {
	mu      sync.Mutex
	updates []netdisc.LinkSnapshot
}

func (m *mockSnapshotUpdater) UpdateSnapshot(s netdisc.LinkSnapshot) {
	m.mu.Lock()
	m.updates = append(m.updates, s.Clone())
	m.mu.Unlock()
}

func (m *mockSnapshotUpdater) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.updates)
}

func (m *mockSnapshotUpdater) Last() netdisc.LinkSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.updates[len(m.updates)-1]
}

func TestPcapSessionDialer_SplitNICAndSnapshotFanOut(t *testing.T) {
	mac4 := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x04, 0x04}
	gwMAC4 := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x04, 0xfe}
	mac6 := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x06, 0x06}
	gwMAC6 := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x06, 0xfe}
	gwMAC6New := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x06, 0xff}

	// Split-NIC dual-stack snapshot matching ir02 (IPv4 on ens192, IPv6 on ens224).
	splitSnap := netdisc.LinkSnapshot{
		InterfaceName:  "ens192",
		InterfaceIndex: 2,
		LocalMAC:       mac4,
		IPv4: &netdisc.FamilyInfo{
			InterfaceName:  "ens192",
			InterfaceIndex: 2,
			LocalMAC:       mac4,
			LocalIP:        netip.MustParseAddr("198.51.100.29"),
			GatewayIP:      netip.MustParseAddr("198.51.100.1"),
			GatewayMAC:     gwMAC4,
		},
		IPv6: &netdisc.FamilyInfo{
			InterfaceName:  "ens224",
			InterfaceIndex: 3,
			LocalMAC:       mac6,
			LocalIP:        netip.MustParseAddr("2001:db8:1::641"),
			GatewayIP:      netip.MustParseAddr("fe80::1"),
			GatewayMAC:     gwMAC6,
		},
	}

	// 1. Verify per-family split-NIC selection.
	v4Snap := SnapshotForFamily(splitSnap, FamilyIPv4)
	if v4Snap.InterfaceName != "ens192" || v4Snap.InterfaceIndex != 2 || !bytes.Equal(v4Snap.LocalMAC, mac4) {
		t.Fatalf("IPv4 split-NIC mismatch: iface=%q idx=%d mac=%s", v4Snap.InterfaceName, v4Snap.InterfaceIndex, v4Snap.LocalMAC)
	}
	v6Snap := SnapshotForFamily(splitSnap, FamilyIPv6)
	if v6Snap.InterfaceName != "ens224" || v6Snap.InterfaceIndex != 3 || !bytes.Equal(v6Snap.LocalMAC, mac6) {
		t.Fatalf("IPv6 split-NIC mismatch: iface=%q idx=%d mac=%s", v6Snap.InterfaceName, v6Snap.InterfaceIndex, v6Snap.LocalMAC)
	}

	// 2. Verify PcapSessionDialer fans out live SnapshotUpdates with per-family NICs,
	// unregisters cleanly on session close, and Close() terminates reader without closing channel.
	updatesCh := make(chan netdisc.LinkSnapshot, 4)
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	iranCfg, _ := newTestPairConfigs(t, "splitnic.example.test", psk)

	dialer, err := NewPcapSessionDialer(PcapSessionDialerOptions{
		Config:          iranCfg,
		InitialSnapshot: splitSnap,
		SnapshotUpdates: updatesCh,
	})
	if err != nil {
		t.Fatalf("NewPcapSessionDialer: %v", err)
	}

	sub4 := &mockSnapshotUpdater{}
	sub6 := &mockSnapshotUpdater{}
	unsub4 := dialer.registerSnapshotSub(FamilyIPv4, sub4)
	unsub6 := dialer.registerSnapshotSub(FamilyIPv6, sub6)

	updated := splitSnap.Clone()
	updated.IPv6.GatewayMAC = gwMAC6New
	updatesCh <- updated

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (sub4.Count() == 0 || sub6.Count() == 0) {
		time.Sleep(10 * time.Millisecond)
	}
	if sub4.Count() != 1 || sub6.Count() != 1 {
		t.Fatalf("expected 1 fan-out update each, got sub4=%d sub6=%d", sub4.Count(), sub6.Count())
	}
	if got := sub4.Last(); got.InterfaceName != "ens192" || !bytes.Equal(got.LocalMAC, mac4) {
		t.Fatalf("sub4 received wrong NIC: %q mac=%s", got.InterfaceName, got.LocalMAC)
	}
	if got := sub6.Last(); got.InterfaceName != "ens224" || !bytes.Equal(got.LocalMAC, mac6) || !bytes.Equal(got.IPv6.GatewayMAC, gwMAC6New) {
		t.Fatalf("sub6 received wrong NIC or stale gwMAC: %q mac=%s gw=%s", got.InterfaceName, got.LocalMAC, got.IPv6.GatewayMAC)
	}

	// Unregister sub4 -> subsequent updates only hit sub6!
	unsub4()
	dialer.UpdateSnapshot(updated)
	if sub4.Count() != 1 || sub6.Count() != 2 {
		t.Fatalf("expected unsubscribed sub4 unchanged (1) and sub6 incremented (2), got sub4=%d sub6=%d",
			sub4.Count(), sub6.Count())
	}
	unsub6()

	// Close() must return cleanly even though updatesCh is still open (no goroutine leak).
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- dialer.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("PcapSessionDialer.Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("PcapSessionDialer.Close blocked waiting on open SnapshotUpdates channel")
	}
}

type mockDualStackPktConn struct {
	net.PacketConn
	flowLocal netip.AddrPort
	wireRxAt  time.Time
}

func (m *mockDualStackPktConn) FlowLocalAddr(_ netip.AddrPort) (netip.AddrPort, bool) {
	return m.flowLocal, true
}

func (m *mockDualStackPktConn) FlowLastRxAt(_ netip.AddrPort) time.Time {
	return m.wireRxAt
}

func TestPoolManager_KeepaliveAndProbeSkipRecentlyActiveSession(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))

	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	iranCfg, _ := newTestPairConfigs(t, "active-ka.example.test", psk)
	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(false)
	iranCfg.Stealth.Idle.KeepaliveMin = irconfig.D(15 * time.Second)
	iranCfg.Stealth.Idle.KeepaliveMax = irconfig.D(30 * time.Second)
	iranCfg.Network.Failover.ProbeInterval = irconfig.D(5 * time.Second)

	// Create a client session backed by a blackhole UDP socket (so any PPING would hang & time out!).
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	blackhole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_ = pc.Close()
		t.Fatalf("ListenPacket blackhole: %v", err)
	}
	defer blackhole.Close()

	remAP := netip.MustParseAddrPort(blackhole.LocalAddr().String())
	sess, err := NewClientSession(pc, ClientSessionOptions{
		ID:         "sess-sat",
		Family:     FamilyIPv4,
		RemoteAddr: remAP,
		Config:     iranCfg,
		Clock:      clk,
	})
	if err != nil {
		_ = pc.Close()
		t.Fatalf("NewClientSession: %v", err)
	}

	// Simulate recent authenticated RX bytes on the saturated session (1s ago).
	sess.bytesRx.Store(4096)
	sess.lastRxNs.Store(clk.Now().Add(-1 * time.Second).UnixNano())

	mgr, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer: SessionDialerFunc(func(_ context.Context, _ DialRequest) (*StealthSession, error) {
			return nil, errors.New("unexpected dial")
		}),
		Clock:       clk,
		PingTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		_ = sess.Close()
		t.Fatalf("NewPoolManager: %v", err)
	}
	mgr.ctx, mgr.cancel = context.WithCancel(context.Background())
	defer func() {
		mgr.cancel()
		mgr.wg.Wait()
		if err := sess.Close(); err != nil {
			t.Errorf("StealthSession.Close returned unexpected error (double-close?): %v", err)
		}
	}()

	mgr.mu.Lock()
	mgr.sessions = []*managedSession{{sess: sess, expiresAt: clk.Now().Add(time.Hour)}}
	mgr.mu.Unlock()

	// 1. handleKeepalive must see recent RX activity and MUST NOT ping or assassinate the session.
	mgr.handleKeepalive()
	mgr.wg.Wait()
	if sess.IsClosed() || mgr.sessionCount() != 1 {
		t.Fatalf("handleKeepalive assassinated recently active session (closed=%v count=%d)", sess.IsClosed(), mgr.sessionCount())
	}

	// 2. defaultProbe must also treat recently active family as healthy without blocking on PPING.
	probeCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := mgr.defaultProbe(probeCtx, FamilyIPv4); err != nil {
		t.Fatalf("defaultProbe failed on recently active session: %v", err)
	}

	// 3. Verify FlowLocalAddrQuerier and FlowLastRxQuerier (unidirectional KCP-ACK-only liveness) on a dual-stack PacketConn.
	srvPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket srv: %v", err)
	}
	defer srvPC.Close()
	ackTime := clk.Now().Add(-500 * time.Millisecond)
	dualPC := &mockDualStackPktConn{
		PacketConn: srvPC,
		flowLocal:  netip.MustParseAddrPort("203.0.113.192:9443"),
		wireRxAt:   ackTime,
	}
	kcpConn, err := kcp.NewConn(remAP.String(), nil, 0, 0, dualPC)
	if err != nil {
		t.Fatalf("kcp.NewConn: %v", err)
	}
	params, _ := iranCfg.Transport.ResolveKCPParams()
	srvSess, err := newServerSession("srv-v4", kcpConn, dualPC, iranCfg, params, 1500)
	if err != nil {
		_ = kcpConn.Close()
		t.Fatalf("newServerSession: %v", err)
	}
	if srvSess.LocalAddr() != "203.0.113.192:9443" {
		t.Fatalf("expected FlowLocalAddr 203.0.113.192:9443, got %q", srvSess.LocalAddr())
	}
	if !srvSess.LastRxAt().Equal(ackTime) {
		t.Fatalf("expected LastRxAt to reflect authenticated wire ACK timestamp %v, got %v", ackTime, srvSess.LastRxAt())
	}
	if err := srvSess.Close(); err != nil {
		t.Fatalf("srvSess.Close returned unexpected error: %v", err)
	}
}

func TestPoolManager_ActiveMTUAndMultiSessionPathIDs(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC))
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	iranCfg, _ := newTestPairConfigs(t, "mtu-stats.example.test", psk)
	iranCfg.Network.Mode = irconfig.ModeIPv4
	iranCfg.Network.MTUIPv4 = 1200
	iranCfg.Transport.Engine = irconfig.EngineV2
	iranCfg.ApplyDefaults()

	mgr, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer: SessionDialerFunc(func(_ context.Context, _ DialRequest) (*StealthSession, error) {
			return nil, errors.New("unexpected dial")
		}),
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}

	// 1. Idle / 0 sessions -> ActiveMTU must fall back to configured base MTU (1200).
	if got := mgr.Stats().ActiveMTU; got != 1200 {
		t.Fatalf("idle PoolStats.ActiveMTU = %d, want configured base 1200", got)
	}

	// 2. Attach 2 active v2 irproto sessions and simulate PLPMTUD stepping up MTU to 1396.
	makeSess := func(id string) (*StealthSession, func()) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			_ = pc.Close()
			t.Fatalf("ListenPacket peer: %v", err)
		}
		remAP := netip.MustParseAddrPort(peer.LocalAddr().String())
		s, err := NewClientSession(pc, ClientSessionOptions{
			ID:         id,
			Family:     FamilyIPv4,
			RemoteAddr: remAP,
			Config:     iranCfg,
			Clock:      clk,
		})
		if err != nil {
			_ = pc.Close()
			_ = peer.Close()
			t.Fatalf("NewClientSession(%s): %v", id, err)
		}
		return s, func() {
			_ = s.Close()
			_ = peer.Close()
		}
	}

	s1, clean1 := makeSess("sess-1")
	defer clean1()
	s2, clean2 := makeSess("sess-2")
	defer clean2()

	s1.SetKCPMTU(1396)
	s2.SetKCPMTU(1360)

	mgr.mu.Lock()
	mgr.sessions = []*managedSession{
		{sess: s1, expiresAt: clk.Now().Add(time.Hour)},
		{sess: s2, expiresAt: clk.Now().Add(time.Hour)},
	}
	mgr.mu.Unlock()

	ps := mgr.Stats()
	if ps.ActiveMTU != 1396 {
		t.Fatalf("active PoolStats.ActiveMTU = %d, want live PLPMTUD 1396", ps.ActiveMTU)
	}

	// 3. Verify PathStats carries distinct SessionIDs for both sessions sharing PathID=0.
	if len(ps.PathStats) != 2 {
		t.Fatalf("expected 2 PathStats entries across 2 sessions, got %d (%+v)", len(ps.PathStats), ps.PathStats)
	}
	seenSess := map[string]bool{}
	for _, p := range ps.PathStats {
		if p.SessionID == "" {
			t.Fatalf("PathStats missing SessionID: %+v", p)
		}
		seenSess[p.SessionID] = true
	}
	if !seenSess["sess-1"] || !seenSess["sess-2"] {
		t.Fatalf("expected SessionIDs sess-1 and sess-2 in PathStats, got %+v", ps.PathStats)
	}
}
