package pool

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/status"
	"paqet/internal/stealth/tls13"
)

func TestPoolManager_AutoPuncherCacheCooldownAndEscalationInvalidation(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)
	iranCfg, _ := newTestPairConfigs(t, "auto-puncher-cache.example.test", psk)
	iranCfg.Network.Mode = irconfig.ModeIPv4
	iranCfg.Stealth.Mode = irconfig.StealthModeAuto
	iranCfg.Stealth.Desync.Strategy = irconfig.DesyncStrategyAuto
	iranCfg.Stealth.Idle.ZeroChatter = irconfig.BoolPtr(false)

	fc := newFakeClock(time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))

	var (
		mu       sync.Mutex
		dialReqs []DialRequest
		failOnce atomic.Bool
	)
	dialer := SessionDialerFunc(func(_ context.Context, req DialRequest) (*StealthSession, error) {
		mu.Lock()
		dialReqs = append(dialReqs, req)
		mu.Unlock()
		if failOnce.Swap(false) {
			return nil, errors.New("cached strategy blocked by escalated censor")
		}
		return nil, errors.New("unused")
	})

	pm, err := NewPoolManager(iranCfg, PoolManagerOptions{
		Dialer: dialer,
		Clock:  fc,
	})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}

	// Initially, active desync strategy defaults to "none", and DialRequest asks for ("auto", "auto").
	if got := pm.Stats().ActiveDesyncStrategy; got != irconfig.DesyncStrategyNone {
		t.Fatalf("initial ActiveDesyncStrategy = %q, want %q", got, irconfig.DesyncStrategyNone)
	}
	req0, err := pm.buildDialRequestWithProbe(FamilyIPv4, false)
	if err != nil {
		t.Fatalf("buildDialRequestWithProbe: %v", err)
	}
	if req0.StealthMode != irconfig.StealthModeAuto || req0.DesyncStrategy != irconfig.DesyncStrategyAuto {
		t.Fatalf("initial DialRequest = (%q, %q), want (auto, auto)", req0.StealthMode, req0.DesyncStrategy)
	}

	// Record a winning Auto-Puncher result: tls13_real + split_disorder.
	pm.recordActiveStealthAndDesync(irconfig.StealthModeTLS13Real, irconfig.DesyncStrategySplitDisorder)
	ps := pm.Stats()
	if ps.ActiveStealthMode != irconfig.StealthModeTLS13Real || ps.ActiveDesyncStrategy != irconfig.DesyncStrategySplitDisorder {
		t.Fatalf("PoolStats = (%q, %q), want (tls13_real, split_disorder)", ps.ActiveStealthMode, ps.ActiveDesyncStrategy)
	}

	// Within cooldown, subsequent dials reuse cached (tls13_real, split_disorder) directly.
	fc.Advance(10 * time.Minute)
	if pm.allowTLS13RecoveryRetry() {
		t.Fatal("expected cooldown to suppress re-probe at 10m")
	}
	reqCached, err := pm.buildDialRequestWithProbe(FamilyIPv4, false)
	if err != nil {
		t.Fatalf("buildDialRequestWithProbe(cached): %v", err)
	}
	if reqCached.StealthMode != irconfig.StealthModeTLS13Real || reqCached.DesyncStrategy != irconfig.DesyncStrategySplitDisorder {
		t.Fatalf("cached DialRequest = (%q, %q), want (tls13_real, split_disorder)", reqCached.StealthMode, reqCached.DesyncStrategy)
	}

	// Simulate cached strategy failing due to censor escalation -> dialManagedSessionWithProbe must
	// invalidate the cache and immediately retry with full (auto, auto) cascade!
	failOnce.Store(true)
	_, _ = pm.dialManagedSessionWithProbe(context.Background(), FamilyIPv4, false)
	mu.Lock()
	if len(dialReqs) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 dial attempts (cached then full cascade), got %d", len(dialReqs))
	}
	first, second := dialReqs[0], dialReqs[1]
	mu.Unlock()
	if first.DesyncStrategy != irconfig.DesyncStrategySplitDisorder {
		t.Fatalf("first attempt should use cached split_disorder, got %q", first.DesyncStrategy)
	}
	if second.StealthMode != irconfig.StealthModeAuto || second.DesyncStrategy != irconfig.DesyncStrategyAuto {
		t.Fatalf("second attempt after invalidation should cascade (auto, auto), got (%q, %q)", second.StealthMode, second.DesyncStrategy)
	}

	// Record Step 5 winner: stateless_psk + custom_flags, then advance past 15m cooldown to verify re-probe.
	pm.recordActiveStealthAndDesync(irconfig.StealthModeStatelessPSK, irconfig.DesyncStrategyCustomFlags)
	if pm.ActiveStealthMode() != irconfig.StealthModeStatelessPSK || pm.ActiveDesyncStrategy() != irconfig.DesyncStrategyCustomFlags {
		t.Fatalf("expected (stateless_psk, custom_flags), got (%q, %q)", pm.ActiveStealthMode(), pm.ActiveDesyncStrategy())
	}

	// Verify GET /status JSON schema exposes active_desync_strategy cleanly.
	srv, err := status.NewServer("127.0.0.1:0", status.SnapshotFunc(func() status.Snapshot {
		st := pm.Stats()
		return status.Snapshot{
			Instance:             iranCfg.Instance,
			Role:                 iranCfg.Role,
			Profile:              iranCfg.Transport.Profile,
			ActiveStealthMode:    st.ActiveStealthMode,
			ActiveDesyncStrategy: st.ActiveDesyncStrategy,
			RSTCanaryOK:          true,
		}
	}))
	if err != nil {
		t.Fatalf("status.NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("status.Start: %v", err)
	}
	defer srv.Shutdown(context.Background())

	resp, err := http.Get("http://" + srv.Addr() + "/status")
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	defer resp.Body.Close()
	var snap status.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode /status: %v", err)
	}
	if snap.ActiveDesyncStrategy != irconfig.DesyncStrategyCustomFlags {
		t.Fatalf("GET /status active_desync_strategy = %q, want %q", snap.ActiveDesyncStrategy, irconfig.DesyncStrategyCustomFlags)
	}

	// Advance past 15m cooldown -> re-probe is allowed and produces ("auto", "auto").
	fc.Advance(16 * time.Minute)
	if !pm.allowTLS13RecoveryRetry() {
		t.Fatal("expected re-probe allowed after 16m cooldown")
	}
	reqReprobe, err := pm.buildDialRequestWithProbe(FamilyIPv4, true)
	if err != nil {
		t.Fatalf("buildDialRequestWithProbe(reprobe): %v", err)
	}
	if reqReprobe.StealthMode != irconfig.StealthModeAuto || reqReprobe.DesyncStrategy != irconfig.DesyncStrategyAuto {
		t.Fatalf("re-probe DialRequest = (%q, %q), want (auto, auto)", reqReprobe.StealthMode, reqReprobe.DesyncStrategy)
	}
}
