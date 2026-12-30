//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Guard owns an attached Linux eBPF TCX Egress Zero-RST Guard program and link.
// Calling Close detaches the TCX link and closes the underlying program FD idempotently.
type Guard struct {
	ifaceName string
	ifIndex   int
	insnCount int

	mu     sync.Mutex
	link   link.Link
	prog   *ciliumebpf.Program
	closed bool
}

// AttachTCX compiles the pure-Go eBPF Zero-RST Guard, loads it into the Linux kernel,
// and attaches it strictly on TC Egress (BPF_TCX_EGRESS, Linux >= 6.6) on ifaceName.
//
// CRITICAL: Never attaches on TC Ingress so AF_PACKET RX (ptype_all) is never starved.
// On any error (unsupported kernel < 6.6, ENOSYS, EPERM, missing NIC), all opened FDs
// are released immediately so zero BPF resources leak.
func AttachTCX(ifaceName string, cfg GuardConfig) (*Guard, error) {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return nil, errors.New("ebpf: interface name is required")
	}

	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("ebpf: lookup interface %q: %w", ifaceName, err)
	}

	spec, err := BuildRSTGuardSpec(cfg)
	if err != nil {
		return nil, err
	}

	prog, err := ciliumebpf.NewProgram(spec)
	if err != nil {
		return nil, fmt.Errorf("ebpf: load TC egress RST guard program: %w", err)
	}

	lnk, err := link.AttachTCX(link.TCXOptions{
		Interface: ifi.Index,
		Program:   prog,
		Attach:    ciliumebpf.AttachTCXEgress,
	})
	if err != nil {
		_ = prog.Close()
		return nil, fmt.Errorf("ebpf: attach TCX egress guard on %q (ifindex=%d): %w", ifaceName, ifi.Index, err)
	}

	return &Guard{
		ifaceName: ifaceName,
		ifIndex:   ifi.Index,
		insnCount: len(spec.Instructions),
		link:      lnk,
		prog:      prog,
	}, nil
}

// InterfaceName returns the network interface name this guard is attached to.
func (g *Guard) InterfaceName() string {
	if g == nil {
		return ""
	}
	return g.ifaceName
}

// InterfaceIndex returns the Linux interface index this guard is attached to.
func (g *Guard) InterfaceIndex() int {
	if g == nil {
		return 0
	}
	return g.ifIndex
}

// InstructionCount returns the number of assembled eBPF instructions in the loaded program.
func (g *Guard) InstructionCount() int {
	if g == nil {
		return 0
	}
	return g.insnCount
}

// Close detaches the TCX egress link and releases the BPF program FD.
// It is safe to call multiple times or on a nil Guard.
func (g *Guard) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	lnk := g.link
	prog := g.prog
	g.link = nil
	g.prog = nil
	g.mu.Unlock()

	var errs []error
	if lnk != nil {
		if err := lnk.Close(); err != nil {
			errs = append(errs, fmt.Errorf("ebpf: detach TCX egress link on %q: %w", g.ifaceName, err))
		}
	}
	if prog != nil {
		if err := prog.Close(); err != nil {
			errs = append(errs, fmt.Errorf("ebpf: close TC egress program on %q: %w", g.ifaceName, err))
		}
	}
	return errors.Join(errs...)
}
