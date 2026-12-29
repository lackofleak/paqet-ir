package pool

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"

	"paqet/internal/irconfig"
)

// IdleOptions configures the Zero-Idle-Chatter controller.
type IdleOptions struct {
	ZeroChatter  bool
	IdleCloseMin time.Duration
	IdleCloseMax time.Duration
	KeepaliveMin time.Duration
	KeepaliveMax time.Duration

	Clock        Clock
	RandDuration func(min, max time.Duration) time.Duration
	OnIdleClose  func()
	OnKeepalive  func()
}

// IdleController enforces Zero-Idle-Chatter stealth economy:
//   - Starts in idle_sleeping == true when zero_chatter == true (0 packets on wire).
//   - While activeStreams > 0, schedules jittered liveness checks in [keepalive_min, keepalive_max].
//   - When activeStreams drops to 0, arms a randomized idle timer in [idle_close_min, idle_close_max];
//     on expiry (if still 0 streams), triggers graceful session teardown (FIN) and re-enters idle_sleeping.
//   - Lazily wakes on next stream open.
type IdleController struct {
	zeroChatter  bool
	idleCloseMin time.Duration
	idleCloseMax time.Duration
	keepaliveMin time.Duration
	keepaliveMax time.Duration

	clock       Clock
	randDur     func(min, max time.Duration) time.Duration
	onIdleClose func()
	onKeepalive func()

	mu            sync.Mutex
	sleeping      bool
	activeStreams int64
	started       bool
	stopped       bool

	idleGen      uint64
	idleTimer    Timer
	keepaliveGen uint64
	kaTimer      Timer

	wakeCh   chan struct{}
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// NewIdleController creates an IdleController from IdleOptions.
func NewIdleController(opts IdleOptions) *IdleController {
	idleMin := opts.IdleCloseMin
	if idleMin <= 0 {
		idleMin = irconfig.DefaultIdleCloseMin
	}
	idleMax := opts.IdleCloseMax
	if idleMax < idleMin {
		idleMax = idleMin
	}
	kaMin := opts.KeepaliveMin
	if kaMin <= 0 {
		kaMin = irconfig.DefaultKeepaliveMin
	}
	kaMax := opts.KeepaliveMax
	if kaMax < kaMin {
		kaMax = kaMin
	}
	clk := opts.Clock
	if clk == nil {
		clk = RealClock{}
	}
	randDur := opts.RandDuration
	if randDur == nil {
		randDur = cryptoRandDuration
	}

	return &IdleController{
		zeroChatter:  opts.ZeroChatter,
		idleCloseMin: idleMin,
		idleCloseMax: idleMax,
		keepaliveMin: kaMin,
		keepaliveMax: kaMax,
		clock:        clk,
		randDur:      randDur,
		onIdleClose:  opts.OnIdleClose,
		onKeepalive:  opts.OnKeepalive,
		sleeping:     opts.ZeroChatter, // Starts asleep when zero_chatter == true
		wakeCh:       make(chan struct{}, 1),
		stopCh:       make(chan struct{}),
	}
}

// Start launches the IdleController's timer coordination goroutine.
// If zero_chatter is true, zero timers or keepalive packets run until Wake / StreamOpened.
func (ic *IdleController) Start(ctx context.Context) {
	ic.mu.Lock()
	if ic.started || ic.stopped {
		ic.mu.Unlock()
		return
	}
	ic.started = true
	if !ic.zeroChatter {
		ic.armKeepaliveLocked()
	}
	ic.mu.Unlock()

	ic.wg.Add(1)
	go ic.loop(ctx)
}

// Stop halts all idle/keepalive timers and waits for the background loop to exit.
func (ic *IdleController) Stop() {
	ic.stopOnce.Do(func() {
		ic.mu.Lock()
		ic.stopped = true
		ic.cancelIdleLocked()
		ic.cancelKeepaliveLocked()
		ic.mu.Unlock()
		close(ic.stopCh)
		ic.wg.Wait()
	})
}

// ZeroChatter reports whether zero-idle-chatter mode is enabled.
func (ic *IdleController) ZeroChatter() bool {
	return ic.zeroChatter
}

// IsSleeping reports whether the pool is currently in zero-chatter idle sleep.
func (ic *IdleController) IsSleeping() bool {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	return ic.sleeping
}

// ActiveStreams returns the current active stream count tracked by IdleController.
func (ic *IdleController) ActiveStreams() int64 {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	return ic.activeStreams
}

// Wake exits idle_sleeping (if sleeping) and cancels any pending idle-close timer.
// Returns true if this call transitioned from sleeping -> awake.
func (ic *IdleController) Wake() bool {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.stopped {
		return false
	}
	ic.cancelIdleLocked()
	if ic.sleeping {
		ic.sleeping = false
		ic.signalLoopLocked()
		return true
	}
	return false
}

// SleepIfEmpty immediately returns to idle_sleeping if zero_chatter is enabled
// and there are no active streams (e.g., if lazy wake failed before any session opened).
func (ic *IdleController) SleepIfEmpty() bool {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if !ic.zeroChatter || ic.activeStreams > 0 || ic.stopped {
		return false
	}
	ic.cancelIdleLocked()
	ic.cancelKeepaliveLocked()
	ic.sleeping = true
	ic.signalLoopLocked()
	return true
}

// StreamOpened records a new active stream, cancels any pending idle-close timer,
// wakes from idle_sleeping if needed, and starts jittered active keepalives.
func (ic *IdleController) StreamOpened() {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.stopped {
		return
	}
	ic.activeStreams++
	ic.sleeping = false
	ic.cancelIdleLocked()
	if ic.kaTimer == nil {
		ic.armKeepaliveLocked()
	}
	ic.signalLoopLocked()
}

// StreamClosed records a closed stream. When activeStreams drops to 0 in
// zero_chatter mode, stops active keepalives and arms the randomized idle-close timer.
func (ic *IdleController) StreamClosed() {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.activeStreams > 0 {
		ic.activeStreams--
	}
	if ic.stopped {
		return
	}
	if ic.activeStreams == 0 && ic.zeroChatter {
		ic.cancelKeepaliveLocked()
		ic.armIdleLocked()
		ic.signalLoopLocked()
	}
}

func (ic *IdleController) armIdleLocked() {
	ic.idleGen++
	d := ic.randDur(ic.idleCloseMin, ic.idleCloseMax)
	if ic.idleTimer != nil {
		ic.idleTimer.Stop()
	}
	ic.idleTimer = ic.clock.NewTimer(d)
}

func (ic *IdleController) cancelIdleLocked() {
	ic.idleGen++
	if ic.idleTimer != nil {
		ic.idleTimer.Stop()
		ic.idleTimer = nil
	}
}

func (ic *IdleController) armKeepaliveLocked() {
	ic.keepaliveGen++
	d := ic.randDur(ic.keepaliveMin, ic.keepaliveMax)
	if ic.kaTimer != nil {
		ic.kaTimer.Stop()
	}
	ic.kaTimer = ic.clock.NewTimer(d)
}

func (ic *IdleController) cancelKeepaliveLocked() {
	ic.keepaliveGen++
	if ic.kaTimer != nil {
		ic.kaTimer.Stop()
		ic.kaTimer = nil
	}
}

func (ic *IdleController) signalLoopLocked() {
	select {
	case ic.wakeCh <- struct{}{}:
	default:
	}
}

func (ic *IdleController) loop(ctx context.Context) {
	defer ic.wg.Done()

	for {
		ic.mu.Lock()
		var idleC, kaC <-chan time.Time
		idleGen := ic.idleGen
		kaGen := ic.keepaliveGen
		if ic.idleTimer != nil {
			idleC = ic.idleTimer.C()
		}
		if ic.kaTimer != nil {
			kaC = ic.kaTimer.C()
		}
		ic.mu.Unlock()

		select {
		case <-ctx.Done():
			return
		case <-ic.stopCh:
			return
		case <-ic.wakeCh:
			continue

		case <-idleC:
			var shouldClose bool
			ic.mu.Lock()
			if !ic.stopped && ic.idleGen == idleGen && ic.activeStreams == 0 && ic.zeroChatter {
				ic.idleTimer = nil
				ic.cancelKeepaliveLocked()
				ic.sleeping = true
				shouldClose = true
			}
			ic.mu.Unlock()
			if shouldClose && ic.onIdleClose != nil {
				ic.onIdleClose()
			}

		case <-kaC:
			var shouldKeepalive bool
			ic.mu.Lock()
			if !ic.stopped && ic.keepaliveGen == kaGen && !ic.sleeping && (!ic.zeroChatter || ic.activeStreams > 0) {
				shouldKeepalive = true
				ic.armKeepaliveLocked()
			} else if ic.keepaliveGen == kaGen {
				ic.kaTimer = nil
			}
			ic.mu.Unlock()
			if shouldKeepalive && ic.onKeepalive != nil {
				ic.onKeepalive()
			}
		}
	}
}

// cryptoRandDuration returns a cryptographically uniform random duration in [minD, maxD].
func cryptoRandDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	span := uint64(maxD - minD + 1)
	var b [8]byte
	_, _ = rand.Read(b[:])
	return minD + time.Duration(binary.BigEndian.Uint64(b[:])%span)
}
