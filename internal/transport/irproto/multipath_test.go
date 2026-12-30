package irproto

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestMultipath_FailClosedUnauthenticatedPathAttachRejected(t *testing.T) {
	srvNet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvNet.Close()

	secret := []byte("0123456789abcdef0123456789abcdef")
	ln, err := Listen(srvNet, Config{
		Profile:        "balanced",
		PathAuthSecret: secret,
		MultipathMode:  "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Establish a legitimate primary client Conn.
	cli0, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli0.Close()

	cConn, err := Dial(cli0, srvNet.LocalAddr(), Config{
		Profile:        "balanced",
		PathAuthSecret: secret,
		MultipathMode:  "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cConn.Close()

	// Open a legitimate stream to spawn the server Conn.
	st, err := cConn.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}

	sConn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer sConn.Close()

	// 1. Legitimate secondary subflow attaches cleanly with matching secret.
	cli1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli1.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pid, err := cConn.AttachPath(ctx, cli1, srvNet.LocalAddr(), "ipv4")
	if err != nil {
		t.Fatalf("legitimate AttachPath failed: %v", err)
	}
	if pid != 1 || cConn.ActivePathCount() != 2 {
		t.Fatalf("expected pathID=1 and ActivePathCount=2, got pid=%d active=%d", pid, cConn.ActivePathCount())
	}

	// 2. Attacker attempts to attach with wrong HMAC tag -> MUST be rejected fail-closed with 0 reply bytes!
	attacker, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	badTag := computePathAuthTag([]byte("wrong-secret-0000000000000000000"), pathAttachDomain, cConn.SessionID(), 2)
	forged := buildPathAuthPacket(1, 2, frameTypePathAttach, pathAuthFrame{
		PathID:    2,
		SessionID: cConn.SessionID(),
		Tag:       badTag,
	})
	if _, err := attacker.WriteTo(forged, srvNet.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	// Verify 0 reply bytes sent to attacker and server active path count stays 2!
	_ = attacker.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var rx [256]byte
	if n, _, err := attacker.ReadFrom(rx[:]); err == nil && n > 0 {
		t.Fatalf("expected fail-closed 0 reply bytes to forged PathAttach, got %d bytes", n)
	}
	if got := sConn.ActivePathCount(); got != 2 {
		t.Fatalf("forged PathAttach modified server path count: got %d, want 2", got)
	}
}

func TestMultipath_HighLossDegradesPathAndShedsBulkTraffic(t *testing.T) {
	cPC0, sPC0 := newSimPacketPair(40*time.Millisecond, 0, 0, 0)
	defer cPC0.Close()
	defer sPC0.Close()
	cPC1, sPC1 := newSimPacketPair(40*time.Millisecond, 0, 0, 0)
	defer cPC1.Close()
	defer sPC1.Close()

	c := newConn(cPC0, sPC0.LocalAddr(), false, false, Config{
		Profile:       "balanced",
		MultipathMode: "stripe",
		PacingEnabled: false,
	}, nil)
	defer c.Close()

	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	c.mu.Lock()
	p0 := c.paths[0]
	p1 := newPathState(1, "ipv4", cPC1, sPC1.LocalAddr(), false, newBBRController(c.cfg), true)
	c.paths[1] = p1

	// Give both paths healthy RTT baselines.
	p0.cc.OnRTTSample(now, 40*time.Millisecond, 0)
	p1.cc.OnRTTSample(now, 40*time.Millisecond, 0)

	// Feed 25%–40% loss onto Path 0 over 40 packets while Path 1 stays at 0% loss.
	for i := 0; i < 40; i++ {
		p0Acked := (i % 3) != 0 // ~33% loss on Path 0
		p0.observeOutcome(p0Acked)
		c.updatePathLossDegradationLocked(p0, now)

		p1.observeOutcome(true) // 0% loss on Path 1
		c.updatePathLossDegradationLocked(p1, now)
	}

	if !p0.degraded || !p0.degradedByLoss {
		c.mu.Unlock()
		t.Fatalf("expected Path 0 at ~33%% loss to flip degraded=true (loss=%.2f, degraded=%v, byLoss=%v)",
			p0.effectiveLossRate(), p0.degraded, p0.degradedByLoss)
	}
	if p1.degraded {
		c.mu.Unlock()
		t.Fatalf("expected healthy Path 1 to remain degraded=false")
	}

	// Verify striping scheduler sheds 100% of bulk packets onto healthy Path 1!
	for i := 0; i < 50; i++ {
		chosen, _, canSend := c.selectBulkPathLocked(now, 1200)
		if !canSend || chosen == nil {
			c.mu.Unlock()
			t.Fatalf("expected bulk scheduler to pick a path on iteration %d", i)
		}
		if chosen.id != 1 {
			c.mu.Unlock()
			t.Fatalf("expected bulk traffic shed away from degraded Path 0 onto Path 1, got path %d", chosen.id)
		}
	}

	// Verify a single surviving ACK on Path 0 does NOT prematurely clear loss-based degradation.
	p0.observeOutcome(true)
	c.updatePathLossDegradationLocked(p0, now)
	if !p0.degraded {
		c.mu.Unlock()
		t.Fatal("single ACK must not prematurely clear loss-based degradation")
	}

	// Verify invariant: NEVER mark ALL active paths degraded simultaneously if only 1 path remains healthy!
	for i := 0; i < 40; i++ {
		p1.observeOutcome(i%2 == 0) // 50% loss on Path 1 while Path 0 is already degraded
		c.updatePathLossDegradationLocked(p1, now)
	}
	if p1.degraded {
		c.mu.Unlock()
		t.Fatal("must NEVER mark the last remaining non-degraded path degraded")
	}

	// Verify clean hysteresis recovery: when Path 0's loss drops back to 0% (< 8%), it recovers.
	for i := 0; i < 80; i++ {
		p0.observeOutcome(true)
		c.updatePathLossDegradationLocked(p0, now)
	}
	if p0.degraded {
		c.mu.Unlock()
		t.Fatalf("expected Path 0 to recover after loss dropped below 8%% (loss=%.3f)", p0.effectiveLossRate())
	}
	c.mu.Unlock()
}
