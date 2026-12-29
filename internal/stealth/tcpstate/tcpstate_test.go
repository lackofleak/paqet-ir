package tcpstate

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math/rand"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestFlowKey_CanonicalIPv4Mapped(t *testing.T) {
	v4 := netip.MustParseAddrPort("203.0.113.10:443")
	v4Mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:203.0.113.10"), 443)
	loc := netip.MustParseAddrPort("198.51.100.5:51234")

	k1 := NewFlowKey(loc, v4)
	k2 := NewFlowKey(loc, v4Mapped)
	if k1 != k2 {
		t.Fatalf("expected identical FlowKeys, got %v vs %v", k1, k2)
	}
	if k1.IsIPv6() {
		t.Fatalf("expected IPv4 FlowKey, got IsIPv6=true")
	}

	k6a := NewFlowKey(netip.MustParseAddrPort("[2001:db8::1]:50000"), netip.MustParseAddrPort("[2001:db8::2]:443"))
	k6b := NewFlowKey(netip.MustParseAddrPort("[2001:db8::1]:50001"), netip.MustParseAddrPort("[2001:db8::2]:443"))
	if !k6a.IsIPv6() {
		t.Fatalf("expected IPv6 FlowKey")
	}
	fl1 := DeriveIPv6FlowLabel(k6a)
	fl2 := DeriveIPv6FlowLabel(k6a)
	fl3 := DeriveIPv6FlowLabel(k6b)
	if fl1 == 0 || fl1 > 0x000FFFFF {
		t.Fatalf("invalid 20-bit FlowLabel: %#x", fl1)
	}
	if fl1 != fl2 {
		t.Fatalf("FlowLabel not deterministic: %#x vs %#x", fl1, fl2)
	}
	if fl1 == fl3 {
		t.Fatalf("expected distinct FlowLabels for distinct 4-tuples")
	}
}

func TestTCB_LinuxHeaderProfileAndOptionsOrder(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }

	// Test IPv4 profile
	clientKey := NewFlowKey(netip.MustParseAddrPort("198.51.100.2:41234"), netip.MustParseAddrPort("203.0.113.9:443"))
	serverKey := clientKey.Reverse()

	clientTCB := NewTCB(clientKey, TCBOptions{IfaceMTU: 1500, Now: clock})
	serverTCB := NewTCB(serverKey, TCBOptions{IfaceMTU: 1500, Now: clock})

	syn := clientTCB.BuildSYN()
	if clientTCB.State() != StateSynSent {
		t.Fatalf("expected SYN_SENT, got %s", clientTCB.State())
	}
	if !syn.Flags.SYN || syn.Flags.ACK || syn.Flags.ECE || syn.Flags.CWR || syn.Flags.NS {
		t.Fatalf("unexpected SYN flags: %+v", syn.Flags)
	}
	if syn.IPv4TTL != 64 || !syn.IPv4DF || syn.IPv4TOS != 0 {
		t.Fatalf("unexpected IPv4 profile: TTL=%d DF=%v TOS=%d", syn.IPv4TTL, syn.IPv4DF, syn.IPv4TOS)
	}
	if syn.Window != LinuxInitWindow {
		t.Fatalf("expected unscaled SYN window %d, got %d", LinuxInitWindow, syn.Window)
	}
	if syn.TSEcr != 0 {
		t.Fatalf("expected TSecr=0 on SYN, got %d", syn.TSEcr)
	}
	if syn.MSS != 1460 || syn.WScale != 7 || !syn.SACKOK {
		t.Fatalf("unexpected SYN options: MSS=%d WScale=%d SACKOK=%v", syn.MSS, syn.WScale, syn.SACKOK)
	}

	// Verify exact byte-level Linux SYN option order:
	// MSS(2,4,1460) | SACKPerm(4,2) | TS(8,10,TSVal,0) | NOP(1) | WScale(3,3,7)
	synOpts := EncodeTCPOptions(syn)
	if len(synOpts) != 20 {
		t.Fatalf("expected 20B SYN options, got %d", len(synOpts))
	}
	if synOpts[0] != TCPOptionKindMSS || synOpts[1] != 4 || binary.BigEndian.Uint16(synOpts[2:4]) != 1460 {
		t.Fatalf("byte 0..3 not MSS=1460: %x", synOpts[0:4])
	}
	if synOpts[4] != TCPOptionKindSACKPermitted || synOpts[5] != 2 {
		t.Fatalf("byte 4..5 not SACKPermitted: %x", synOpts[4:6])
	}
	if synOpts[6] != TCPOptionKindTimestamps || synOpts[7] != 10 ||
		binary.BigEndian.Uint32(synOpts[8:12]) != syn.TSVal ||
		binary.BigEndian.Uint32(synOpts[12:16]) != 0 {
		t.Fatalf("byte 6..15 not Timestamps(TSVal,0): %x", synOpts[6:16])
	}
	if synOpts[16] != TCPOptionKindNop {
		t.Fatalf("byte 16 not NOP: %x", synOpts[16])
	}
	if synOpts[17] != TCPOptionKindWindowScale || synOpts[18] != 3 || synOpts[19] != 7 {
		t.Fatalf("byte 17..19 not WindowScale=7: %x", synOpts[17:20])
	}

	// Advance clock by 25ms, server accepts SYN -> SYN+ACK
	now = now.Add(25 * time.Millisecond)
	synAck, err := serverTCB.AcceptSYN(syn)
	if err != nil {
		t.Fatalf("AcceptSYN failed: %v", err)
	}
	if serverTCB.State() != StateSynReceived {
		t.Fatalf("expected SYN_RECEIVED, got %s", serverTCB.State())
	}
	if !synAck.Flags.SYN || !synAck.Flags.ACK || synAck.Flags.ECE || synAck.Flags.CWR {
		t.Fatalf("unexpected SYN-ACK flags: %+v", synAck.Flags)
	}
	if synAck.Ack != syn.Seq+1 {
		t.Fatalf("SYN-ACK Ack=%d, want %d", synAck.Ack, syn.Seq+1)
	}
	if synAck.TSEcr != syn.TSVal {
		t.Fatalf("SYN-ACK TSecr=%d, want client TSVal=%d", synAck.TSEcr, syn.TSVal)
	}
	// Verify SYN-ACK options round-trip via DecodeTCPOptions
	parsedSA := DecodeTCPOptions(EncodeTCPOptions(synAck))
	if parsedSA.MSS != 1460 || !parsedSA.SACKOK || !parsedSA.HasTS || parsedSA.TSVal != synAck.TSVal || parsedSA.TSEcr != syn.TSVal || parsedSA.WScale != 7 {
		t.Fatalf("DecodeTCPOptions mismatch: %+v", parsedSA)
	}

	// Client completes handshake -> ACK
	now = now.Add(25 * time.Millisecond)
	ack, err := clientTCB.HandleSYNACK(synAck)
	if err != nil {
		t.Fatalf("HandleSYNACK failed: %v", err)
	}
	if clientTCB.State() != StateEstablished {
		t.Fatalf("expected ESTABLISHED, got %s", clientTCB.State())
	}
	if ack.Seq != syn.Seq+1 || ack.Ack != synAck.Seq+1 {
		t.Fatalf("ACK seq/ack mismatch: seq=%d ack=%d", ack.Seq, ack.Ack)
	}
	if ack.IPv4ID != syn.IPv4ID+1 {
		t.Fatalf("expected monotonic IPv4ID: %d -> %d", syn.IPv4ID, ack.IPv4ID)
	}
	if ack.Window == 65535 || ack.Window > 1000 {
		t.Fatalf("expected realistic scaled window in ESTABLISHED, got %d", ack.Window)
	}

	// Verify data/ACK option order: NOP(1), NOP(1), Timestamps(8, 10, TSVal, TSEcr)
	ackOpts := EncodeTCPOptions(ack)
	if len(ackOpts) != 12 || ackOpts[0] != TCPOptionKindNop || ackOpts[1] != TCPOptionKindNop || ackOpts[2] != TCPOptionKindTimestamps || ackOpts[3] != 10 {
		t.Fatalf("unexpected data/ACK options: %x", ackOpts)
	}
	if binary.BigEndian.Uint32(ackOpts[8:12]) != synAck.TSVal {
		t.Fatalf("expected TSecr=%d, got %d", synAck.TSVal, binary.BigEndian.Uint32(ackOpts[8:12]))
	}

	if err := serverTCB.HandleHandshakeACK(ack); err != nil {
		t.Fatalf("HandleHandshakeACK failed: %v", err)
	}
	if serverTCB.State() != StateEstablished {
		t.Fatalf("expected server ESTABLISHED, got %s", serverTCB.State())
	}

	// Verify IPv6 profile (MSS=1440, HopLimit=64, TC=0, non-zero 20-bit FlowLabel)
	v6Key := NewFlowKey(netip.MustParseAddrPort("[2001:db8::10]:45000"), netip.MustParseAddrPort("[2001:db8::20]:443"))
	v6TCB := NewTCB(v6Key, TCBOptions{IfaceMTU: 1500, Now: clock})
	v6Syn := v6TCB.BuildSYN()
	if v6Syn.MSS != 1440 || v6Syn.IPv6HopLim != 64 || v6Syn.IPv6TC != 0 || v6Syn.IPv6Flow == 0 || v6Syn.IPv6Flow > 0x000FFFFF {
		t.Fatalf("unexpected IPv6 SYN header profile: %+v", v6Syn)
	}
}

func TestTCB_SeqAckProgressionPureAckAndFIN(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }

	cKey := NewFlowKey(netip.MustParseAddrPort("198.51.100.1:40000"), netip.MustParseAddrPort("203.0.113.1:443"))
	cTCB := NewTCB(cKey, TCBOptions{Now: clock})
	sTCB := NewTCB(cKey.Reverse(), TCBOptions{Now: clock})

	syn := cTCB.BuildSYN()
	sa, err := sTCB.AcceptSYN(syn)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := cTCB.HandleSYNACK(sa)
	if err != nil {
		t.Fatal(err)
	}
	if err := sTCB.HandleHandshakeACK(ack); err != nil {
		t.Fatal(err)
	}

	// Verify HandshakeConn's AdvanceRcvNxtInOrder keeps DelayedAckSegments = 2.
	hsTCB := NewTCB(cKey.Reverse(), TCBOptions{Now: clock})
	if hsTCB.AdvanceRcvNxtInOrder(100) {
		t.Fatalf("AdvanceRcvNxtInOrder 1st segment should defer ACK")
	}
	if !hsTCB.AdvanceRcvNxtInOrder(100) {
		t.Fatalf("AdvanceRcvNxtInOrder 2nd segment must trigger immediate ACK (DelayedAckSegments=%d)", DelayedAckSegments)
	}
	_ = hsTCB.BuildPureACK()

	// Unidirectional Data Mode burst: segments 1..(DataModeAckSegments-1) defer ACK,
	// and the 16th segment triggers immediate ACK (DataModeAckSegments = 16).
	if DataModeAckSegments != 16 {
		t.Fatalf("expected DataModeAckSegments=16, got %d", DataModeAckSegments)
	}
	seg1 := cTCB.BuildDataSegment(make([]byte, 500), false)
	seg2 := cTCB.BuildDataSegment(make([]byte, 700), true)
	if seg2.Seq != seg1.Seq+500 {
		t.Fatalf("expected Seq to advance by 500, got %d -> %d", seg1.Seq, seg2.Seq)
	}

	shouldAck1, old1 := sTCB.OnDataModeSegment(seg1)
	if shouldAck1 || old1 {
		t.Fatalf("1st segment should defer ACK (delayed-ACK), got shouldAck=%v old=%v", shouldAck1, old1)
	}
	if !sTCB.NeedAck() {
		t.Fatalf("expected NeedAck=true after 1st segment")
	}
	// Before 40ms, delayed ACK should not fire.
	if sTCB.ShouldDelayedAck(now.Add(20 * time.Millisecond)) {
		t.Fatalf("delayed ACK fired too early")
	}
	// After 40ms, delayed ACK should fire.
	if !sTCB.ShouldDelayedAck(now.Add(45 * time.Millisecond)) {
		t.Fatalf("delayed ACK should fire after 40ms")
	}

	// 2nd through 15th segments keep deferring ACK in Data Mode.
	shouldAck2, old2 := sTCB.OnDataModeSegment(seg2)
	if shouldAck2 || old2 {
		t.Fatalf("2nd Data Mode segment should defer ACK (threshold=%d), got shouldAck=%v old=%v", DataModeAckSegments, shouldAck2, old2)
	}
	lastSeg := seg2
	for i := 3; i < DataModeAckSegments; i++ {
		lastSeg = cTCB.BuildDataSegment(make([]byte, 200), true)
		sa, old := sTCB.OnDataModeSegment(lastSeg)
		if sa || old {
			t.Fatalf("segment %d should defer ACK in Data Mode, got shouldAck=%v old=%v", i, sa, old)
		}
	}
	// 16th segment triggers immediate ACK.
	lastSeg = cTCB.BuildDataSegment(make([]byte, 200), true)
	shouldAck16, old16 := sTCB.OnDataModeSegment(lastSeg)
	if !shouldAck16 || old16 {
		t.Fatalf("16th Data Mode segment must trigger immediate pure ACK")
	}
	pureAck := sTCB.BuildPureACK()
	if len(pureAck.Payload) != 0 || !pureAck.Flags.ACK || pureAck.Flags.PSH || pureAck.Ack != lastSeg.Seq+uint32(len(lastSeg.Payload)) {
		t.Fatalf("unexpected pure ACK: %+v", pureAck)
	}
	if sTCB.NeedAck() {
		t.Fatalf("BuildPureACK must clear NeedAck")
	}

	// Graceful FIN teardown.
	fin := cTCB.BuildFIN()
	if cTCB.State() != StateFinWait1 || !fin.Flags.FIN || !fin.Flags.ACK {
		t.Fatalf("unexpected client FIN state/flags: %s %+v", cTCB.State(), fin.Flags)
	}
	if cTCB.SndNxt() != fin.Seq+1 {
		t.Fatalf("FIN must consume 1 sequence number")
	}
	shouldAckFin, _ := sTCB.OnDataModeSegment(fin)
	if !shouldAckFin || sTCB.State() != StateCloseWait {
		t.Fatalf("expected server CLOSE_WAIT + immediate ACK on FIN, got %s ack=%v", sTCB.State(), shouldAckFin)
	}
	sFin := sTCB.BuildFIN()
	if sTCB.State() != StateClosed || !sFin.Flags.FIN || !sFin.Flags.ACK {
		t.Fatalf("expected server CLOSED after its FIN, got %s", sTCB.State())
	}
}

func TestHandshakeConn_Under20PercentPacketLoss(t *testing.T) {
	cKey := NewFlowKey(netip.MustParseAddrPort("198.51.100.11:50123"), netip.MustParseAddrPort("203.0.113.22:443"))
	cTCB := NewTCB(cKey, TCBOptions{IfaceMTU: 1500})
	sTCB := NewTCB(cKey.Reverse(), TCBOptions{IfaceMTU: 1500})

	var mu sync.Mutex
	rng := rand.New(rand.NewSource(42))
	var cConn, sConn *HandshakeConn
	var droppedCount int

	sendWithLoss := func(target **HandshakeConn, seg Segment) error {
		mu.Lock()
		drop := rng.Float64() < 0.20 // 20% packet loss
		if drop {
			droppedCount++
			mu.Unlock()
			return nil
		}
		dst := *target
		mu.Unlock()

		// Deliver asynchronously with tiny jitter to simulate a real network.
		cp := seg.Clone()
		cp.Local, cp.Remote = seg.Remote, seg.Local
		go func() {
			time.Sleep(time.Millisecond)
			if dst != nil {
				dst.Deliver(cp)
			}
		}()
		return nil
	}

	var serverInitOnce sync.Once
	synArrived := make(chan Segment, 1)

	opts := HandshakeConnOptions{
		InitialRTO:    30 * time.Millisecond,
		MaxRTO:        200 * time.Millisecond,
		MaxRetransmit: 20,
		DelayedAck:    15 * time.Millisecond,
	}

	cConn = NewHandshakeConn(cTCB, func(seg Segment) error {
		mu.Lock()
		drop := rng.Float64() < 0.20
		if drop {
			droppedCount++
			mu.Unlock()
			return nil
		}
		dst := sConn
		mu.Unlock()

		cp := seg.Clone()
		cp.Local, cp.Remote = seg.Remote, seg.Local
		if cp.Flags.SYN && !cp.Flags.ACK {
			serverInitOnce.Do(func() {
				synArrived <- cp
			})
			if dst != nil {
				go dst.Deliver(cp)
			}
			return nil
		}
		go func() {
			time.Sleep(time.Millisecond)
			if dst != nil {
				dst.Deliver(cp)
			}
		}()
		return nil
	}, opts)
	defer cConn.Close()

	sConn = NewHandshakeConn(sTCB, func(seg Segment) error {
		return sendWithLoss(&cConn, seg)
	}, opts)
	defer sConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Run 3-way handshake + multi-segment bidirectional payload transfer (~12 KiB each way).
	clientPayload := bytes.Repeat([]byte("CLIENT-HANDSHAKE-FLIGHT-"), 512) // ~12 KiB
	serverPayload := bytes.Repeat([]byte("SERVER-CERT-CHAIN-DATA!!"), 512) // ~12 KiB

	errCh := make(chan error, 2)

	go func() {
		var syn Segment
		select {
		case syn = <-synArrived:
		case <-ctx.Done():
			errCh <- ctx.Err()
			return
		}
		if err := sConn.AcceptHandshake(ctx, syn); err != nil {
			errCh <- err
			return
		}
		got := make([]byte, len(clientPayload))
		if _, err := io.ReadFull(sConn, got); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(got, clientPayload) {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := sConn.Write(serverPayload); err != nil {
			errCh <- err
			return
		}
		if err := sConn.Flush(ctx); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	go func() {
		if err := cConn.DialHandshake(ctx); err != nil {
			errCh <- err
			return
		}
		if _, err := cConn.Write(clientPayload); err != nil {
			errCh <- err
			return
		}
		got := make([]byte, len(serverPayload))
		if _, err := io.ReadFull(cConn, got); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(got, serverPayload) {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if err := cConn.Flush(ctx); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("HandshakeConn transfer under 20%% loss failed: %v", err)
		}
	}

	cSnap, _ := cConn.Detach()
	sSnap, _ := sConn.Detach()

	if cSnap.SndNxt != sSnap.RcvNxt || sSnap.SndNxt != cSnap.RcvNxt {
		t.Fatalf("post-detach sequence mismatch: client(snd=%d,rcv=%d) server(snd=%d,rcv=%d)",
			cSnap.SndNxt, cSnap.RcvNxt, sSnap.SndNxt, sSnap.RcvNxt)
	}
	mu.Lock()
	drops := droppedCount
	mu.Unlock()
	if drops == 0 {
		t.Fatalf("expected simulated drops > 0")
	}
	t.Logf("HandshakeConn transferred %d bytes bidirectionally with %d simulated dropped packets; final synced seqs ok",
		len(clientPayload)+len(serverPayload), drops)
}

func TestTCB_WindowAutotunesForHighBDPDataMode(t *testing.T) {
	key := NewFlowKey(
		netip.MustParseAddrPort("[2001:db8:100::641]:44444"),
		netip.MustParseAddrPort("[2001:db8:200::192]:9443"),
	)
	cli := NewTCB(key, TCBOptions{IfaceMTU: 1500})
	srv := NewTCB(NewFlowKey(key.Remote, key.Local), TCBOptions{IfaceMTU: 1500})

	syn := cli.BuildSYN()
	if syn.Window != LinuxInitWindow || syn.WScale != LinuxWScale {
		t.Fatalf("SYN window/wscale mismatch: win=%d wscale=%d", syn.Window, syn.WScale)
	}
	synAck, err := srv.AcceptSYN(syn)
	if err != nil {
		t.Fatalf("AcceptSYN: %v", err)
	}
	if synAck.Window != LinuxInitWindow || synAck.WScale != LinuxWScale {
		t.Fatalf("SYN-ACK window/wscale mismatch: win=%d wscale=%d", synAck.Window, synAck.WScale)
	}
	ack, err := cli.HandleSYNACK(synAck)
	if err != nil {
		t.Fatalf("HandleSYNACK: %v", err)
	}
	if ack.Window < LinuxScaledWinBase || ack.Window > LinuxScaledWinBase+4 {
		t.Fatalf("initial 3-way handshake ACK window should be ~%d, got %d", LinuxScaledWinBase, ack.Window)
	}

	// Once handshake payload arrives (e.g., TLS ClientHello), window autotunes up to Ubuntu 6 MiB ceiling.
	srv.AdvanceRcvNxtInOrder(512)
	srvResp := srv.BuildDataSegment([]byte("server-hello"), true)
	scaledBytes := int(srvResp.Window) << LinuxWScale
	if scaledBytes < 4*1024*1024 {
		t.Fatalf("expected autotuned window >= 4 MiB after handshake data, got %d bytes (raw win=%d)", scaledBytes, srvResp.Window)
	}

	// Data Mode TCB restored from snapshot must also advertise the autotuned high-BDP window.
	dataTCB := NewTCBFromSnapshot(srv.Snapshot(), nil)
	dataAck := dataTCB.BuildPureACK()
	dataScaledBytes := int(dataAck.Window) << LinuxWScale
	if dataScaledBytes < 4*1024*1024 {
		t.Fatalf("expected Data Mode autotuned window >= 4 MiB, got %d bytes (raw win=%d)", dataScaledBytes, dataAck.Window)
	}
}

func TestStatelessEstablishedTCB_HygieneAndMonotonicSeqAck(t *testing.T) {
	key := NewFlowKey(
		netip.MustParseAddrPort("[2001:db8:100::10]:45678"),
		netip.MustParseAddrPort("[2001:db8:200::20]:443"),
	)
	cli := NewStatelessEstablishedTCB(key, TCBOptions{IfaceMTU: 1500})
	if cli.State() != StateEstablished {
		t.Fatalf("expected StateEstablished, got %s", cli.State())
	}

	initPayload := bytes.Repeat([]byte{0xab}, 96)
	seg1 := cli.BuildDataSegment(initPayload, true)
	if seg1.Flags.SYN || seg1.Flags.RST || !seg1.Flags.PSH || !seg1.Flags.ACK {
		t.Fatalf("unexpected stateless initial flags: %+v", seg1.Flags)
	}
	if seg1.IPv6TC != 0 || seg1.IPv6HopLim != LinuxHopLimit || seg1.IPv6Flow == 0 || seg1.IPv6Flow > 0x000FFFFF {
		t.Fatalf("unexpected IPv6 hygiene: TC=%d Hop=%d Flow=0x%x", seg1.IPv6TC, seg1.IPv6HopLim, seg1.IPv6Flow)
	}
	if !seg1.HasTS || seg1.TSEcr == 0 {
		t.Fatalf("expected Linux Timestamps option with non-zero initial TSEcr, got HasTS=%v TSEcr=%d", seg1.HasTS, seg1.TSEcr)
	}
	if scaledBytes := int(seg1.Window) << LinuxWScale; scaledBytes < 4*1024*1024 {
		t.Fatalf("expected 6 MiB autotuned receive window, got %d bytes", scaledBytes)
	}

	// Server initializes stateless established TCB aligned with seg1.
	srvKey := key.Reverse()
	srv := NewStatelessEstablishedServerTCB(srvKey, seg1, uint32(len(initPayload)), TCBOptions{IfaceMTU: 1500})
	if srv.State() != StateEstablished {
		t.Fatalf("expected server StateEstablished, got %s", srv.State())
	}
	if srv.SndNxt() != seg1.Ack {
		t.Fatalf("server sndNxt=%d must equal client initial Ack=%d", srv.SndNxt(), seg1.Ack)
	}
	if srv.RcvNxt() != seg1.Seq+uint32(len(initPayload)) {
		t.Fatalf("server rcvNxt=%d must equal seg1 end=%d", srv.RcvNxt(), seg1.Seq+uint32(len(initPayload)))
	}

	// Verify monotonic seq/ack progression across subsequent bidirectional packets.
	srvSeg := srv.BuildDataSegment([]byte("server-cover"), true)
	if srvSeg.Seq != cli.RcvNxt() {
		t.Fatalf("server seq=%d != client rcvNxt=%d", srvSeg.Seq, cli.RcvNxt())
	}
	_, isOld := cli.OnDataModeSegment(srvSeg)
	if isOld {
		t.Fatalf("server first segment should not be treated as old retransmit")
	}
	seg2 := cli.BuildDataSegment([]byte("client-data-2"), true)
	if seg2.Seq != seg1.Seq+uint32(len(initPayload)) {
		t.Fatalf("client seq not monotonic: got %d want %d", seg2.Seq, seg1.Seq+uint32(len(initPayload)))
	}
	if seg2.Ack != srvSeg.Seq+uint32(len(srvSeg.Payload)) {
		t.Fatalf("client ack not monotonic: got %d want %d", seg2.Ack, srvSeg.Seq+uint32(len(srvSeg.Payload)))
	}
	if seg2.TSEcr != srvSeg.TSVal {
		t.Fatalf("client TSEcr=%d did not lock onto server TSVal=%d", seg2.TSEcr, srvSeg.TSVal)
	}
}
