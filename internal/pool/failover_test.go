package pool

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/irconfig"
)

// fakeClock is a concurrency-safe manual clock for deterministic hysteresis and timer tests.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NewTimer(d time.Duration) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{
		clk:      c,
		deadline: c.now.Add(d),
		active:   true,
		ch:       make(chan time.Time, 1),
	}
	if d <= 0 {
		t.active = false
		t.ch <- c.now
	}
	c.timers = append(c.timers, t)
	return t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	var due []*fakeTimer
	for _, t := range c.timers {
		if t.active && !now.Before(t.deadline) {
			t.active = false
			due = append(due, t)
		}
	}
	c.mu.Unlock()

	for _, t := range due {
		select {
		case t.ch <- now:
		default:
		}
	}
}

type fakeTimer struct {
	clk      *fakeClock
	deadline time.Time
	active   bool
	ch       chan time.Time
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Stop() bool {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	was := t.active
	t.active = false
	return was
}

func (t *fakeTimer) Reset(d time.Duration) bool {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	was := t.active
	// Drain any unconsumed tick.
	select {
	case <-t.ch:
	default:
	}
	t.deadline = t.clk.now.Add(d)
	if d <= 0 {
		t.active = false
		t.ch <- t.clk.now
	} else {
		t.active = true
	}
	return was
}

func TestFailover_DualStackHysteresisAndIdleSuppression(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

	var (
		ipv6Down    atomic.Bool
		idleSleep   atomic.Bool
		probeCount  atomic.Int64
		switchMu    sync.Mutex
		switches    []string
	)
	idleSleep.Store(true)

	fc := NewFailoverController(FailoverOptions{
		Mode:            irconfig.ModeDual,
		PreferIPv6:      true,
		ProbeInterval:   5 * time.Second,
		DownThreshold:   3,
		RecoverCooldown: 60 * time.Second,
		Clock:           clk,
		IsIdle:          idleSleep.Load,
		Prober: ProberFunc(func(_ context.Context, family string) error {
			probeCount.Add(1)
			if family == FamilyIPv6 && ipv6Down.Load() {
				return errors.New("ipv6 blackout")
			}
			return nil
		}),
		OnSwitch: func(newFamily string) {
			switchMu.Lock()
			switches = append(switches, newFamily)
			switchMu.Unlock()
		},
	})

	if fc.ActiveFamily() != FamilyIPv6 || fc.State() != FailoverStatePreferredActive {
		t.Fatalf("initial state mismatch: family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	ctx := context.Background()

	// 1. Probes MUST be suppressed while idle_sleeping == true (0 packets!).
	for i := 0; i < 5; i++ {
		clk.Advance(5 * time.Second)
		fc.ProbeOnce(ctx)
	}
	if probeCount.Load() != 0 {
		t.Fatalf("expected 0 probes while idle_sleeping, got %d", probeCount.Load())
	}

	// 2. Wake up -> IPv6 blackout -> must NOT switch until down_threshold (3) consecutive failures.
	idleSleep.Store(false)
	ipv6Down.Store(true)

	fc.ProbeOnce(ctx) // failure 1
	fc.ProbeOnce(ctx) // failure 2
	if fc.ActiveFamily() != FamilyIPv6 || fc.State() != FailoverStatePreferredActive {
		t.Fatalf("switched prematurely after 2 failures: family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	fc.ProbeOnce(ctx) // failure 3 -> triggers failover!
	if fc.ActiveFamily() != FamilyIPv4 || fc.State() != FailoverStateFailedOver {
		t.Fatalf("expected failover to ipv4 after 3 failures: family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	// 3. IPv6 recovers -> enters "recovering" and stays blocked during recover_cooldown (60s).
	ipv6Down.Store(false)
	clk.Advance(5 * time.Second)
	fc.ProbeOnce(ctx) // T+0 of recovery
	if fc.ActiveFamily() != FamilyIPv4 || fc.State() != FailoverStateRecovering {
		t.Fatalf("expected recovering state while cooling down: family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	clk.Advance(30 * time.Second)
	fc.ProbeOnce(ctx) // T+30s < 60s -> still blocked!
	if fc.ActiveFamily() != FamilyIPv4 || fc.State() != FailoverStateRecovering {
		t.Fatalf("failed back too early at 30s: family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	// 4. Flap during cooldown -> must reset back to failed_over and restart 60s window!
	ipv6Down.Store(true)
	clk.Advance(5 * time.Second)
	fc.ProbeOnce(ctx)
	if fc.ActiveFamily() != FamilyIPv4 || fc.State() != FailoverStateFailedOver {
		t.Fatalf("expected reset to failed_over after flap: family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	// 5. Stable recovery across full 60s recover_cooldown -> fails back to IPv6!
	ipv6Down.Store(false)
	clk.Advance(5 * time.Second)
	fc.ProbeOnce(ctx) // starts new recovery window at t0
	if fc.State() != FailoverStateRecovering {
		t.Fatalf("expected recovering, got %s", fc.State())
	}

	clk.Advance(59 * time.Second)
	fc.ProbeOnce(ctx) // 59s < 60s -> still blocked
	if fc.ActiveFamily() != FamilyIPv4 || fc.State() != FailoverStateRecovering {
		t.Fatalf("failed back at 59s (before 60s cooldown): family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	clk.Advance(1 * time.Second)
	fc.ProbeOnce(ctx) // 60s >= 60s -> failback!
	if fc.ActiveFamily() != FamilyIPv6 || fc.State() != FailoverStatePreferredActive {
		t.Fatalf("expected failback to ipv6 after 60s cooldown: family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	switchMu.Lock()
	gotSwitches := append([]string(nil), switches...)
	switchMu.Unlock()
	if len(gotSwitches) != 2 || gotSwitches[0] != FamilyIPv4 || gotSwitches[1] != FamilyIPv6 {
		t.Fatalf("unexpected failover switches: %v", gotSwitches)
	}
}

func TestFailover_BlackholeStallImmediateSwitch(t *testing.T) {
	clk := newFakeClock(time.Now())
	var switched atomic.Value

	fc := NewFailoverController(FailoverOptions{
		Mode:            irconfig.ModeDual,
		PreferIPv6:      true,
		ProbeInterval:   5 * time.Second,
		DownThreshold:   5,
		RecoverCooldown: 60 * time.Second,
		Clock:           clk,
		OnSwitch:        func(f string) { switched.Store(f) },
	})

	fc.ReportStall(FamilyIPv6)
	if fc.ActiveFamily() != FamilyIPv4 || fc.State() != FailoverStateFailedOver {
		t.Fatalf("expected immediate failover on blackhole stall: family=%s state=%s", fc.ActiveFamily(), fc.State())
	}
	if v, _ := switched.Load().(string); v != FamilyIPv4 {
		t.Fatalf("expected OnSwitch(ipv4), got %q", v)
	}
}

func TestFailover_SingleStackModes(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		expect string
	}{
		{irconfig.ModeIPv6, FamilyIPv6},
		{irconfig.ModeIPv4, FamilyIPv4},
	} {
		fc := NewFailoverController(FailoverOptions{
			Mode:          tc.mode,
			DownThreshold: 1,
		})
		if fc.ActiveFamily() != tc.expect || fc.State() != FailoverStateSingleStack {
			t.Fatalf("mode=%s: got family=%s state=%s", tc.mode, fc.ActiveFamily(), fc.State())
		}
		fc.ReportFailure(tc.expect)
		fc.ReportStall(tc.expect)
		if fc.ActiveFamily() != tc.expect || fc.State() != FailoverStateSingleStack {
			t.Fatalf("single-stack mode=%s unexpectedly changed: family=%s state=%s", tc.mode, fc.ActiveFamily(), fc.State())
		}
		if alt := fc.AlternateFamily(tc.expect); alt != "" {
			t.Fatalf("single-stack mode=%s expected empty AlternateFamily, got %q", tc.mode, alt)
		}
	}
}

func TestFailover_AlternateResetAndSwitchImmediate(t *testing.T) {
	clk := newFakeClock(time.Now())
	var switches []string

	fc := NewFailoverController(FailoverOptions{
		Mode:            irconfig.ModeDual,
		PreferIPv6:      true,
		ProbeInterval:   5 * time.Second,
		DownThreshold:   2,
		RecoverCooldown: 60 * time.Second,
		Clock:           clk,
		OnSwitch:        func(f string) { switches = append(switches, f) },
	})

	if fc.AlternateFamily(FamilyIPv6) != FamilyIPv4 || fc.AlternateFamily(FamilyIPv4) != FamilyIPv6 {
		t.Fatalf("unexpected AlternateFamily mapping")
	}

	// Fail over to backup (ipv4).
	fc.ReportStall(FamilyIPv6)
	if fc.ActiveFamily() != FamilyIPv4 || fc.State() != FailoverStateFailedOver {
		t.Fatalf("expected failed_over on ipv4, got family=%s state=%s", fc.ActiveFamily(), fc.State())
	}

	// ResetToPreferred (used on idle sleep) restores preferred without firing OnSwitch.
	fc.ResetToPreferred()
	if fc.ActiveFamily() != FamilyIPv6 || fc.State() != FailoverStatePreferredActive {
		t.Fatalf("expected preferred_active on ipv6 after ResetToPreferred, got family=%s state=%s", fc.ActiveFamily(), fc.State())
	}
	if len(switches) != 1 {
		t.Fatalf("ResetToPreferred must not emit OnSwitch; got %v", switches)
	}

	// Fail over again, then SwitchImmediate back to ipv6 fires OnSwitch(ipv6).
	fc.ReportStall(FamilyIPv6)
	fc.SwitchImmediate(FamilyIPv6)
	if fc.ActiveFamily() != FamilyIPv6 || fc.State() != FailoverStatePreferredActive {
		t.Fatalf("expected preferred_active after SwitchImmediate(ipv6), got family=%s state=%s", fc.ActiveFamily(), fc.State())
	}
	if len(switches) != 3 || switches[2] != FamilyIPv6 {
		t.Fatalf("unexpected OnSwitch sequence: %v", switches)
	}
}
