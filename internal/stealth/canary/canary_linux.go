//go:build linux

package canary

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"paqet/internal/bpf"
)

const (
	canarySockbuf       = 256 * 1024
	canaryFrameBufLen   = 256
	canaryPollTimeoutMs = 25
)

// Start opens a pure-Go outbound-only Linux AF_PACKET (SOCK_RAW) monitor on ifaceName
// with internal/bpf.CompileCanaryFilter attached via SO_ATTACH_FILTER (zero libpcap/CGo)
// and continuously monitors for kernel-leaked TCP RSTs until ctx is canceled or Close() is called.
func Start(ctx context.Context, ifaceName string, filterOpts bpf.FilterOptions, cfg Config, onLeak func(LeakEvent)) (*Monitor, error) {
	if ifaceName == "" {
		return nil, errors.New("canary: interface name is required")
	}

	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("canary: lookup interface %q: %w", ifaceName, err)
	}

	prog, err := bpf.CompileCanaryFilter(filterOpts)
	if err != nil {
		return nil, fmt.Errorf("canary: compile bpf filter: %w", err)
	}

	ethAllBE := (uint16(unix.ETH_P_ALL)<<8)&0xff00 | (uint16(unix.ETH_P_ALL)>>8)&0x00ff
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, int(ethAllBE))
	if err != nil {
		return nil, fmt.Errorf("canary: open AF_PACKET socket on %q: %w", ifaceName, err)
	}

	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, canarySockbuf)

	fprog := unix.SockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("canary: attach BPF filter on %q: %w", ifaceName, err)
	}

	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: ethAllBE,
		Ifindex:  ifi.Index,
	}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("canary: bind AF_PACKET on %q: %w", ifaceName, err)
	}

	wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("canary: create eventfd: %w", err)
	}

	mon := NewMonitor(cfg, onLeak)
	runCtx, cancel := context.WithCancel(ctx)

	var (
		closed atomic.Bool
		wg     sync.WaitGroup
	)

	mon.stopFn = func() error {
		closed.Store(true)
		cancel()
		var one [8]byte
		binary.LittleEndian.PutUint64(one[:], 1)
		_, _ = unix.Write(wakeFD, one[:])
		wg.Wait()
		_ = unix.Close(fd)
		_ = unix.Close(wakeFD)
		return nil
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		var buf [canaryFrameBufLen]byte
		pollFds := [2]unix.PollFd{
			{Fd: int32(fd), Events: unix.POLLIN},
			{Fd: int32(wakeFD), Events: unix.POLLIN},
		}
		for {
			if closed.Load() || runCtx.Err() != nil {
				return
			}
			nReady, err := unix.Poll(pollFds[:], canaryPollTimeoutMs)
			if err != nil {
				if err == unix.EINTR {
					continue
				}
				return
			}
			if closed.Load() || runCtx.Err() != nil || pollFds[1].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP) != 0 {
				return
			}
			if nReady == 0 || pollFds[0].Revents&unix.POLLIN == 0 {
				continue
			}

			for {
				n, from, rerr := unix.Recvfrom(fd, buf[:], unix.MSG_DONTWAIT)
				if rerr != nil {
					if rerr == unix.EAGAIN || rerr == unix.EWOULDBLOCK {
						break
					}
					if rerr == unix.EINTR {
						continue
					}
					return
				}
				if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype != unix.PACKET_OUTGOING {
					continue
				}
				if n > 0 {
					mon.ProcessPacket(buf[:n])
				}
			}
		}
	}()

	return mon, nil
}
