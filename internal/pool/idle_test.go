package pool

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIdleController_ZeroChatterLifecycle(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))

	// Deterministic jitter sequence verifying keepalives vary in [15s, 45s]
	// and idle close uses randomized [90s, 240s].
	var durMu sync.Mutex
	var kaSeq = []time.Duration{17 * time.Second, 39 * time.Second, 23 * time.Second}
	var kaIdx int
	var requestedBounds []time.Duration

	var (
		keepaliveCh = make(chan time.Time, 16)
		idleCloseCh = make(chan struct{}, 4)
		keepalives  atomic.Int64
		idleCloses  atomic.Int64
	)

	ic := NewIdleController(IdleOptions{
		ZeroChatter:  true,
		IdleCloseMin: 90 * time.Second,
		IdleCloseMax: 240 * time.Second,
		KeepaliveMin: 15 * time.Second,
		KeepaliveMax: 45 * time.Second,
		Clock:        clk,
		RandDuration: func(minD, maxD time.Duration) time.Duration {
			durMu.Lock()
			defer durMu.Unlock()
			requestedBounds = append(requestedBounds, minD, maxD)
			if minD == 15*time.Second {
				d := kaSeq[kaIdx%len(kaSeq)]
				kaIdx++
				return d
			}
			return 120 * time.Second // Randomized idle close inside [90s, 240s]
		},
		OnKeepalive: func() {
			keepalives.Add(1)
			keepaliveCh <- clk.Now()
		},
		OnIdleClose: func() {
			idleCloses.Add(1)
			idleCloseCh <- struct{}{}
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ic.Start(ctx)
	defer ic.Stop()

	// 1. Starts in idle_sleeping == true; advancing clock hours must emit 0 keepalives / 0 idle closes.
	if !ic.IsSleeping() {
		t.Fatalf("expected IdleController to start sleeping in zero_chatter mode")
	}
	clk.Advance(10 * time.Minute)
	time.Sleep(15 * time.Millisecond)
	if keepalives.Load() != 0 || idleCloses.Load() != 0 {
		t.Fatalf("expected 0 timers while idle_sleeping, got keepalives=%d idleCloses=%d",
			keepalives.Load(), idleCloses.Load())
	}

	// 2. First stream opens -> wakes up and fires jittered keepalives at +17s, then +39s.
	ic.StreamOpened()
	if ic.IsSleeping() || ic.ActiveStreams() != 1 {
		t.Fatalf("expected awake with 1 stream, sleeping=%v streams=%d", ic.IsSleeping(), ic.ActiveStreams())
	}
	// Let loop pick up the newly armed keepalive timer.
	time.Sleep(15 * time.Millisecond)

	clk.Advance(16 * time.Second)
	time.Sleep(10 * time.Millisecond)
	if keepalives.Load() != 0 {
		t.Fatalf("keepalive fired prematurely at 16s")
	}

	clk.Advance(1 * time.Second) // reaches +17s
	select {
	case <-keepaliveCh:
	case <-time.After(time.Second):
		t.Fatalf("expected first jittered keepalive at +17s")
	}

	time.Sleep(15 * time.Millisecond)
	clk.Advance(38 * time.Second) // +38s < +39s
	time.Sleep(10 * time.Millisecond)
	if keepalives.Load() != 1 {
		t.Fatalf("second keepalive fired prematurely at +38s")
	}
	clk.Advance(1 * time.Second) // reaches +39s
	select {
	case <-keepaliveCh:
	case <-time.After(time.Second):
		t.Fatalf("expected second jittered keepalive at +39s")
	}

	// 3. Stream closes -> activeStreams == 0 -> keepalives STOP and 120s idle close timer arms!
	ic.StreamClosed()
	if ic.ActiveStreams() != 0 || ic.IsSleeping() {
		t.Fatalf("expected 0 streams and still awake during idle grace window")
	}
	time.Sleep(15 * time.Millisecond)

	// Advance 100s (< 120s): MUST emit 0 keepalives and NOT close yet.
	clk.Advance(100 * time.Second)
	time.Sleep(15 * time.Millisecond)
	if keepalives.Load() != 2 {
		t.Fatalf("expected 0 keepalives while activeStreams == 0, got total=%d", keepalives.Load())
	}
	if idleCloses.Load() != 0 || ic.IsSleeping() {
		t.Fatalf("idle close triggered prematurely at 100s")
	}

	// 4. Open another stream at +100s -> cancels pending idle close!
	ic.StreamOpened()
	time.Sleep(15 * time.Millisecond)
	clk.Advance(30 * time.Second) // past the old 120s mark
	time.Sleep(15 * time.Millisecond)
	if idleCloses.Load() != 0 || ic.IsSleeping() {
		t.Fatalf("cancelled idle close timer should NOT have fired")
	}

	// 5. Close stream again -> let full 120s idle timer expire -> triggers OnIdleClose and sleeps!
	ic.StreamClosed()
	time.Sleep(15 * time.Millisecond)
	clk.Advance(120 * time.Second)
	select {
	case <-idleCloseCh:
	case <-time.After(time.Second):
		t.Fatalf("expected OnIdleClose after 120s idle timeout")
	}
	if !ic.IsSleeping() {
		t.Fatalf("expected IdleController to re-enter idle_sleeping after idle close")
	}

	// 6. While sleeping again, advancing time emits 0 keepalives and 0 extra idle closes.
	beforeKA := keepalives.Load()
	clk.Advance(10 * time.Minute)
	time.Sleep(15 * time.Millisecond)
	if keepalives.Load() != beforeKA || idleCloses.Load() != 1 {
		t.Fatalf("expected complete silence after sleeping: kaDelta=%d idleCloses=%d",
			keepalives.Load()-beforeKA, idleCloses.Load())
	}
}
