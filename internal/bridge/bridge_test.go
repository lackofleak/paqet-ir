package bridge

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"paqet/internal/irconfig"
)

func noopOpener() StreamOpener {
	return StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		return nil, errors.New("not implemented")
	})
}

func TestNewValidation(t *testing.T) {
	if _, err := New(nil, nil, Options{}); err == nil {
		t.Fatal("expected error when opener is nil")
	}

	cases := []struct {
		name string
		fwds []irconfig.ForwardConfig
	}{
		{
			name: "unsupported protocol",
			fwds: []irconfig.ForwardConfig{{Name: "bad", Protocol: "sctp", Listen: "127.0.0.1:0", Target: "127.0.0.1:80"}},
		},
		{
			name: "missing listen",
			fwds: []irconfig.ForwardConfig{{Name: "nolisten", Protocol: "tcp", Listen: "", Target: "127.0.0.1:80"}},
		},
		{
			name: "missing target",
			fwds: []irconfig.ForwardConfig{{Name: "notarget", Protocol: "tcp", Listen: "127.0.0.1:0", Target: ""}},
		},
		{
			name: "duplicate name",
			fwds: []irconfig.ForwardConfig{
				{Name: "dup", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:80"},
				{Name: "dup", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:81"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.fwds, noopOpener(), Options{}); err == nil {
				t.Fatalf("expected error for case %q", tc.name)
			}
		})
	}

	// Empty protocol defaults to tcp and empty names get auto-generated.
	b, err := New([]irconfig.ForwardConfig{
		{Listen: "127.0.0.1:0", Target: "127.0.0.1:18080"},
	}, noopOpener(), Options{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(b.forwards) != 1 || b.forwards[0].Protocol != irconfig.ProtoTCP || b.forwards[0].Name != "tcp-0" {
		t.Fatalf("unexpected normalized forward: %+v", b.forwards)
	}
	if b.opts.HalfCloseTimeout != DefaultHalfCloseTimeout {
		t.Fatalf("expected default HalfCloseTimeout=%v, got %v", DefaultHalfCloseTimeout, b.opts.HalfCloseTimeout)
	}
	if b.opts.UDPIdleTimeout != DefaultUDPIdleTimeout {
		t.Fatalf("expected default UDPIdleTimeout=%v, got %v", DefaultUDPIdleTimeout, b.opts.UDPIdleTimeout)
	}
}

func TestStartCloseLifecycle(t *testing.T) {
	b, err := New([]irconfig.ForwardConfig{
		{Name: "tcp-a", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:10001"},
		{Name: "udp-a", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:10002"},
	}, noopOpener(), Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := b.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if err := b.Start(ctx); !errors.Is(err, ErrAlreadyStarted) {
		t.Fatalf("expected ErrAlreadyStarted, got %v", err)
	}

	addrs := b.BoundAddrs()
	if len(addrs) != 2 || addrs["tcp-a"] == "" || addrs["udp-a"] == "" {
		t.Fatalf("unexpected BoundAddrs: %+v", addrs)
	}
	// Mutating returned map must not affect internal state.
	addrs["tcp-a"] = "mutated"
	if b.BoundAddrs()["tcp-a"] == "mutated" {
		t.Fatal("BoundAddrs returned non-defensive map")
	}

	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close.
	if err := b.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// Start after Close must fail with ErrClosed.
	if err := b.Start(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", err)
	}
}

func TestPartialBindFailureCleansUp(t *testing.T) {
	// Occupy a TCP port so the second forward is guaranteed to fail binding.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer occupied.Close()

	// Pre-pick a free ephemeral TCP port for the first forward to verify it is released on error.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen probe: %v", err)
	}
	firstAddr := probe.Addr().String()
	_ = probe.Close()

	b, err := New([]irconfig.ForwardConfig{
		{Name: "first", Protocol: "tcp", Listen: firstAddr, Target: "127.0.0.1:10001"},
		{Name: "conflict", Protocol: "tcp", Listen: occupied.Addr().String(), Target: "127.0.0.1:10002"},
	}, noopOpener(), Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := b.Start(context.Background()); err == nil {
		_ = b.Close()
		t.Fatal("expected Start to fail on occupied port")
	}

	// Verify firstAddr was cleaned up and can be bound again immediately.
	rebind, err := net.Listen("tcp", firstAddr)
	if err != nil {
		t.Fatalf("first listener leaked after partial Start failure: %v", err)
	}
	_ = rebind.Close()
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for condition: %s", msg)
}
