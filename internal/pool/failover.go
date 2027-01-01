package pool

import (
	"context"
	"sync"
	"time"

	"paqet/internal/irconfig"
)

const (
	FailoverStatePreferredActive = "preferred_active"
	FailoverStateFailedOver      = "failed_over"
	FailoverStateRecovering      = "recovering"
	FailoverStateSingleStack     = "single_stack"
)

// Clock abstracts time and timers for deterministic unit testing of failover,
// idle-chatter, and rotation hysteresis.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

// Timer is the minimal timer interface returned by Clock.NewTimer.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
	Reset(d time.Duration) bool
}

// RealClock implements Clock using the Go standard library time package.
type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }

func (RealClock) NewTimer(d time.Duration) Timer {
	return realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Stop() bool                 { return r.t.Stop() }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }

// Prober checks reachability of a single address family ("ipv6" or "ipv4").
type Prober interface {
	Probe(ctx context.Context, family string) error
}

// ProberFunc adapts a function to the Prober interface.
type ProberFunc func(ctx context.Context, family string) error

func (f ProberFunc) Probe(ctx context.Context, family string) error {
	return f(ctx, family)
}

// FailoverOptions configures the dual-stack IPv6/IPv4 failover state machine.
type FailoverOptions struct {
	Mode            string // "dual", "ipv6", or "ipv4"
	PreferIPv6      bool
	ProbeInterval   time.Duration
	DownThreshold   int
	RecoverCooldown time.Duration
	ProbeTimeout    time.Duration

	Clock    Clock
	Prober   Prober
	IsIdle   func() bool
	OnSwitch func(newFamily string)
}

// FailoverController implements dual-stack IPv6/IPv4 hysteresis failover with
// idle probe suppression (zero probes emitted while idle_sleeping is true).
type FailoverController struct {
	mode            string
	preferred       string
	backup          string
	probeInterval   time.Duration
	downThreshold   int
	recoverCooldown time.Duration
	probeTimeout    time.Duration

	clock    Clock
	prober   Prober
	isIdle   func() bool
	onSwitch func(newFamily string)

	mu            sync.Mutex
	active        string
	state         string
	consecFails   int
	failedOverAt  time.Time
	recoverSince  time.Time
	started       bool
	stopOnce      sync.Once
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

// NewFailoverController constructs a FailoverController for the given options.
func NewFailoverController(opts FailoverOptions) *FailoverController {
	mode := opts.Mode
	if mode == "" {
		mode = irconfig.ModeDual
	}
	probeInterval := opts.ProbeInterval
	if probeInterval <= 0 {
		probeInterval = irconfig.DefaultProbeInterval
	}
	downThreshold := opts.DownThreshold
	if downThreshold < 1 {
		downThreshold = irconfig.DefaultDownThreshold
	}
	recoverCooldown := opts.RecoverCooldown
	if recoverCooldown <= 0 {
		recoverCooldown = irconfig.DefaultRecoverCooldown
	}
	probeTimeout := opts.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = probeInterval
		if probeTimeout > 5*time.Second {
			probeTimeout = 5 * time.Second
		}
	}
	clk := opts.Clock
	if clk == nil {
		clk = RealClock{}
	}

	var pref, backup, state string
	switch mode {
	case irconfig.ModeIPv6:
		pref = FamilyIPv6
		backup = FamilyIPv6
		state = FailoverStateSingleStack
	case irconfig.ModeIPv4:
		pref = FamilyIPv4
		backup = FamilyIPv4
		state = FailoverStateSingleStack
	default:
		mode = irconfig.ModeDual
		if opts.PreferIPv6 {
			pref = FamilyIPv6
			backup = FamilyIPv4
		} else {
			pref = FamilyIPv4
			backup = FamilyIPv6
		}
		state = FailoverStatePreferredActive
	}

	return &FailoverController{
		mode:            mode,
		preferred:       pref,
		backup:          backup,
		probeInterval:   probeInterval,
		downThreshold:   downThreshold,
		recoverCooldown: recoverCooldown,
		probeTimeout:    probeTimeout,
		clock:           clk,
		prober:          opts.Prober,
		isIdle:          opts.IsIdle,
		onSwitch:        opts.OnSwitch,
		active:          pref,
		state:           state,
	}
}

// ActiveFamily returns the currently active address family ("ipv6" or "ipv4").
func (f *FailoverController) ActiveFamily() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}

// PreferredFamily returns the configured preferred family ("ipv6" or "ipv4").
func (f *FailoverController) PreferredFamily() string {
	return f.preferred
}

// BackupFamily returns the backup family in dual-stack mode (or the single family in single-stack).
func (f *FailoverController) BackupFamily() string {
	return f.backup
}

// AlternateFamily returns the other configured address family in dual-stack mode,
// or "" in single-stack mode.
func (f *FailoverController) AlternateFamily(family string) string {
	if f.mode != irconfig.ModeDual {
		return ""
	}
	if family == f.preferred {
		return f.backup
	}
	if family == f.backup {
		return f.preferred
	}
	return ""
}

// ResetToPreferred resets dual-stack failover state back to the preferred family
// without emitting probes or onSwitch callbacks (used on zero-chatter idle sleep
// so the next wake always starts from the preferred family).
func (f *FailoverController) ResetToPreferred() {
	if f.mode != irconfig.ModeDual {
		return
	}
	f.mu.Lock()
	f.active = f.preferred
	f.state = FailoverStatePreferredActive
	f.consecFails = 0
	f.failedOverAt = time.Time{}
	f.recoverSince = time.Time{}
	f.mu.Unlock()
}

// SwitchImmediate transitions dual-stack failover state directly to targetFamily
// (e.g., when a fallback dial on the alternate family succeeds while the active
// family failed). Fires OnSwitch only if the active family actually changed.
func (f *FailoverController) SwitchImmediate(targetFamily string) {
	if f.mode != irconfig.ModeDual {
		return
	}
	now := f.clock.Now()
	var switchedTo string

	f.mu.Lock()
	switch targetFamily {
	case f.preferred:
		if f.active != f.preferred {
			switchedTo = f.preferred
		}
		f.active = f.preferred
		f.state = FailoverStatePreferredActive
		f.consecFails = 0
		f.failedOverAt = time.Time{}
		f.recoverSince = time.Time{}
	case f.backup:
		if f.active != f.backup {
			switchedTo = f.backup
		}
		f.active = f.backup
		f.state = FailoverStateFailedOver
		f.consecFails = 0
		f.failedOverAt = now
		f.recoverSince = time.Time{}
	}
	f.mu.Unlock()

	if switchedTo != "" && f.onSwitch != nil {
		f.onSwitch(switchedTo)
	}
}

// State returns the current failover state ("preferred_active", "failed_over",
// "recovering", or "single_stack").
func (f *FailoverController) State() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}

// Start launches the periodic failover probe loop (no-op in single-stack mode).
func (f *FailoverController) Start(ctx context.Context) {
	if f.mode != irconfig.ModeDual {
		return
	}
	f.mu.Lock()
	if f.started {
		f.mu.Unlock()
		return
	}
	f.started = true
	runCtx, cancel := context.WithCancel(ctx)
	f.cancel = cancel
	f.mu.Unlock()

	f.wg.Add(1)
	go f.loop(runCtx)
}

// Stop terminates the background probe loop and waits for it to exit.
func (f *FailoverController) Stop() {
	f.stopOnce.Do(func() {
		f.mu.Lock()
		cancel := f.cancel
		f.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		f.wg.Wait()
	})
}

func (f *FailoverController) loop(ctx context.Context) {
	defer f.wg.Done()
	timer := f.clock.NewTimer(f.probeInterval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C():
			f.ProbeOnce(ctx)
			if ctx.Err() != nil {
				return
			}
			timer.Reset(f.probeInterval)
		}
	}
}

// ProbeOnce runs a single failover evaluation cycle.
// Probes are strictly suppressed when IsIdle() reports true (Zero-Idle-Chatter).
func (f *FailoverController) ProbeOnce(ctx context.Context) {
	if f.mode != irconfig.ModeDual || f.prober == nil {
		return
	}
	if f.isIdle != nil && f.isIdle() {
		return
	}

	f.mu.Lock()
	curState := f.state
	pref := f.preferred
	f.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, f.probeTimeout)
	err := f.prober.Probe(probeCtx, pref)
	cancel()

	if ctx.Err() != nil {
		return
	}

	switch curState {
	case FailoverStatePreferredActive:
		if err == nil {
			f.ReportSuccess(pref)
		} else {
			f.ReportFailure(pref)
		}

	case FailoverStateFailedOver, FailoverStateRecovering:
		now := f.clock.Now()
		var switchedTo string

		f.mu.Lock()
		if f.state == FailoverStateFailedOver || f.state == FailoverStateRecovering {
			if err != nil {
				// Preferred path is still unhealthy (or flapped during recovery): reset cooldown.
				f.state = FailoverStateFailedOver
				f.recoverSince = time.Time{}
			} else {
				// Preferred path probed healthy! Enforce recover_cooldown hysteresis.
				if f.state == FailoverStateFailedOver || f.recoverSince.IsZero() {
					f.state = FailoverStateRecovering
					f.recoverSince = now
				}
				if now.Sub(f.recoverSince) >= f.recoverCooldown {
					f.active = f.preferred
					f.state = FailoverStatePreferredActive
					f.consecFails = 0
					f.recoverSince = time.Time{}
					switchedTo = f.preferred
				}
			}
		}
		f.mu.Unlock()

		if switchedTo != "" && f.onSwitch != nil {
			f.onSwitch(switchedTo)
		}
	}
}

// ReportFailure records a consecutive failure on family (from probe or dial/stream error).
// When failures on the preferred family reach down_threshold, transitions to backup.
func (f *FailoverController) ReportFailure(family string) {
	if f.mode != irconfig.ModeDual {
		return
	}
	now := f.clock.Now()
	var switchedTo string

	f.mu.Lock()
	if family == f.preferred {
		switch f.state {
		case FailoverStatePreferredActive:
			f.consecFails++
			if f.consecFails >= f.downThreshold {
				f.active = f.backup
				f.state = FailoverStateFailedOver
				f.consecFails = 0
				f.failedOverAt = now
				f.recoverSince = time.Time{}
				switchedTo = f.backup
			}
		case FailoverStateRecovering:
			// Flapped during cooldown: reset recovery window.
			f.state = FailoverStateFailedOver
			f.recoverSince = time.Time{}
		}
	}
	f.mu.Unlock()

	if switchedTo != "" && f.onSwitch != nil {
		f.onSwitch(switchedTo)
	}
}

// ReportSuccess resets the consecutive failure counter for family.
func (f *FailoverController) ReportSuccess(family string) {
	if f.mode != irconfig.ModeDual {
		return
	}
	f.mu.Lock()
	if family == f.active {
		f.consecFails = 0
	}
	f.mu.Unlock()
}

// ReportStall immediately fails over from the preferred family to backup upon
// a confirmed blackhole stall signal (bypassing waiting for remaining probes).
func (f *FailoverController) ReportStall(family string) {
	if f.mode != irconfig.ModeDual {
		return
	}
	now := f.clock.Now()
	var switchedTo string

	f.mu.Lock()
	if family == f.preferred && f.state == FailoverStatePreferredActive {
		f.active = f.backup
		f.state = FailoverStateFailedOver
		f.consecFails = 0
		f.failedOverAt = now
		f.recoverSince = time.Time{}
		switchedTo = f.backup
	}
	f.mu.Unlock()

	if switchedTo != "" && f.onSwitch != nil {
		f.onSwitch(switchedTo)
	}
}
