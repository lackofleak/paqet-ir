//go:build linux

package canary

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket/pcap"

	"paqet/internal/bpf"
)

const (
	canarySockbuf     = 256 * 1024
	canarySnapLen     = 128
	canaryReadTimeout = 50 * time.Millisecond
)

// Start opens a real outbound-only pcap.Handle (pcap.DirectionOut) on ifaceName using
// internal/bpf.BuildCanaryFilter and continuously monitors for kernel-leaked TCP RSTs
// until ctx is canceled or Close() is called.
func Start(ctx context.Context, ifaceName string, filterOpts bpf.FilterOptions, cfg Config, onLeak func(LeakEvent)) (*Monitor, error) {
	if ifaceName == "" {
		return nil, errors.New("canary: interface name is required")
	}

	filterExpr, err := bpf.BuildCanaryFilter(filterOpts)
	if err != nil {
		return nil, fmt.Errorf("canary: build bpf filter: %w", err)
	}

	inactive, err := pcap.NewInactiveHandle(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("canary: create inactive pcap handle on %q: %w", ifaceName, err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetBufferSize(canarySockbuf); err != nil {
		return nil, fmt.Errorf("canary: set buffer size: %w", err)
	}
	if err := inactive.SetSnapLen(canarySnapLen); err != nil {
		return nil, fmt.Errorf("canary: set snaplen: %w", err)
	}
	if err := inactive.SetPromisc(false); err != nil {
		return nil, fmt.Errorf("canary: set promisc: %w", err)
	}
	if err := inactive.SetTimeout(canaryReadTimeout); err != nil {
		return nil, fmt.Errorf("canary: set timeout: %w", err)
	}
	if err := inactive.SetImmediateMode(true); err != nil {
		return nil, fmt.Errorf("canary: set immediate mode: %w", err)
	}

	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("canary: activate pcap handle on %q: %w", ifaceName, err)
	}

	if err := handle.SetDirection(pcap.DirectionOut); err != nil {
		handle.Close()
		return nil, fmt.Errorf("canary: set direction out on %q: %w", ifaceName, err)
	}
	if err := handle.SetBPFFilter(filterExpr); err != nil {
		handle.Close()
		return nil, fmt.Errorf("canary: set BPF filter %q on %q: %w", filterExpr, ifaceName, err)
	}

	mon := NewMonitor(cfg, onLeak)
	runCtx, cancel := context.WithCancel(ctx)

	var (
		closed atomic.Bool
		wg     sync.WaitGroup
		readMu sync.Mutex
	)

	mon.stopFn = func() error {
		closed.Store(true)
		cancel()
		wg.Wait()
		readMu.Lock()
		handle.Close()
		readMu.Unlock()
		return nil
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			if closed.Load() || runCtx.Err() != nil {
				return
			}
			readMu.Lock()
			if closed.Load() {
				readMu.Unlock()
				return
			}
			zdata, _, err := handle.ZeroCopyReadPacketData()
			if err != nil {
				readMu.Unlock()
				if errors.Is(err, pcap.NextErrorTimeoutExpired) {
					continue
				}
				return
			}
			// Copy frame before unlocking so ProcessPacket never races with pcap ring buffer reuse.
			frame := append([]byte(nil), zdata...)
			readMu.Unlock()

			mon.ProcessPacket(frame)
		}
	}()

	return mon, nil
}
