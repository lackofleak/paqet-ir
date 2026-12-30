package bridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/irconfig"
)

const (
	// DefaultHalfCloseTimeout bounds how long the remaining direction of a TCP
	// relay may stay open after the first direction finishes.
	DefaultHalfCloseTimeout = 5 * time.Second

	// DefaultUDPIdleTimeout expires idle per-client UDP NAT entries after no
	// inbound or outbound datagram activity.
	DefaultUDPIdleTimeout = 60 * time.Second

	// DefaultOpenStreamTimeout bounds a single StreamOpener.OpenStream call.
	DefaultOpenStreamTimeout = 15 * time.Second

	// MaxDatagramSize is the maximum payload length representable by the 2-byte
	// big-endian UDP datagram framing prefix.
	MaxDatagramSize = 65535

	copyBufSize = 32 * 1024
)

var (
	ErrAlreadyStarted      = errors.New("bridge: already started")
	ErrClosed              = errors.New("bridge: closed")
	ErrDatagramTooLarge    = errors.New("bridge: datagram payload exceeds 65535 bytes")
	ErrDatagramOversize    = errors.New("bridge: datagram exceeds bypass payload MTU")
	ErrDatagramUnsupported = errors.New("bridge: peer or transport does not support UDP datagram bypass")
)

// StreamOpener opens a tunneled stream for a given protocol ("tcp" or "udp")
// and target endpoint. Defined locally so internal/bridge has zero compile
// dependency on internal/pool.
type StreamOpener interface {
	OpenStream(ctx context.Context, proto, target string) (net.Conn, error)
}

// DatagramConn represents a registered unreliable UDP datagram bypass flow
// with automatic reliable stream fallback for oversized payloads.
type DatagramConn interface {
	SendDatagram(payload []byte) error
	RecvDatagram(ctx context.Context) ([]byte, error)
	MaxDatagramPayload() int
	Close() error
}

// DatagramOpener is optionally implemented by StreamOpener (e.g. *pool.PoolManager)
// to open zero-HoL unreliable UDP datagram bypass flows.
type DatagramOpener interface {
	OpenDatagramFlow(ctx context.Context, target string) (DatagramConn, error)
}

// StreamOpenerFunc adapts a function to StreamOpener.
type StreamOpenerFunc func(ctx context.Context, proto, target string) (net.Conn, error)

// OpenStream invokes f(ctx, proto, target).
func (f StreamOpenerFunc) OpenStream(ctx context.Context, proto, target string) (net.Conn, error) {
	return f(ctx, proto, target)
}

// Options tunes timeouts for Bridge TCP half-close propagation, UDP NAT idle
// expiry, and stream dial operations. Zero values fall back to package defaults.
type Options struct {
	HalfCloseTimeout  time.Duration
	UDPIdleTimeout    time.Duration
	OpenStreamTimeout time.Duration
}

func (o Options) withDefaults() Options {
	if o.HalfCloseTimeout <= 0 {
		o.HalfCloseTimeout = DefaultHalfCloseTimeout
	}
	if o.UDPIdleTimeout <= 0 {
		o.UDPIdleTimeout = DefaultUDPIdleTimeout
	}
	if o.OpenStreamTimeout <= 0 {
		o.OpenStreamTimeout = DefaultOpenStreamTimeout
	}
	return o
}

// Bridge manages local TCP and UDP loopback forwarders backed by a StreamOpener.
type Bridge struct {
	forwards []irconfig.ForwardConfig
	opener   StreamOpener
	opts     Options

	mu          sync.RWMutex
	started     bool
	closed      bool
	ctx         context.Context
	cancel      context.CancelFunc
	stopAfter   func() bool
	tcpListens  []net.Listener
	udpForwards []*udpForwarder
	boundAddrs  map[string]string

	activeConns atomic.Int64
	wg          sync.WaitGroup
}

// New validates and normalizes forwards and constructs a Bridge ready to Start.
func New(forwards []irconfig.ForwardConfig, opener StreamOpener, opts Options) (*Bridge, error) {
	if opener == nil {
		return nil, errors.New("bridge: stream opener must not be nil")
	}

	normalized := make([]irconfig.ForwardConfig, 0, len(forwards))
	seenNames := make(map[string]struct{}, len(forwards))

	for i, fwd := range forwards {
		proto := strings.ToLower(strings.TrimSpace(fwd.Protocol))
		if proto == "" {
			proto = irconfig.ProtoTCP
		}
		if proto != irconfig.ProtoTCP && proto != irconfig.ProtoUDP {
			return nil, fmt.Errorf("bridge: forwards[%d]: unsupported protocol %q", i, fwd.Protocol)
		}

		listen := strings.TrimSpace(fwd.Listen)
		if listen == "" {
			return nil, fmt.Errorf("bridge: forwards[%d]: listen address is required", i)
		}
		target := strings.TrimSpace(fwd.Target)
		if target == "" {
			return nil, fmt.Errorf("bridge: forwards[%d]: target address is required", i)
		}

		name := strings.TrimSpace(fwd.Name)
		if name == "" {
			name = fmt.Sprintf("%s-%d", proto, i)
		}
		if _, dup := seenNames[name]; dup {
			return nil, fmt.Errorf("bridge: forwards[%d]: duplicate forward name %q", i, name)
		}
		seenNames[name] = struct{}{}

		normalized = append(normalized, irconfig.ForwardConfig{
			Name:     name,
			Protocol: proto,
			Listen:   listen,
			Target:   target,
		})
	}

	return &Bridge{
		forwards:   normalized,
		opener:     opener,
		opts:       opts.withDefaults(),
		boundAddrs: make(map[string]string, len(normalized)),
	}, nil
}

// Start binds all configured TCP and UDP listeners and launches their accept/relay
// loops. If any bind fails, all previously bound sockets are closed before returning.
func (b *Bridge) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return ErrClosed
	}
	if b.started {
		b.mu.Unlock()
		return ErrAlreadyStarted
	}

	runCtx, cancel := context.WithCancel(ctx)

	type boundTCP struct {
		fwd irconfig.ForwardConfig
		ln  net.Listener
	}
	var tcpBounds []boundTCP
	var udpBounds []*udpForwarder
	boundAddrs := make(map[string]string, len(b.forwards))

	cleanupOnErr := func() {
		cancel()
		for _, tb := range tcpBounds {
			_ = tb.ln.Close()
		}
		for _, uf := range udpBounds {
			_ = uf.pc.Close()
		}
	}

	for _, fwd := range b.forwards {
		switch fwd.Protocol {
		case irconfig.ProtoTCP:
			ln, err := net.Listen("tcp", fwd.Listen)
			if err != nil {
				cleanupOnErr()
				b.mu.Unlock()
				return fmt.Errorf("bridge: listen tcp %q (%s): %w", fwd.Listen, fwd.Name, err)
			}
			tcpBounds = append(tcpBounds, boundTCP{fwd: fwd, ln: ln})
			boundAddrs[fwd.Name] = ln.Addr().String()

		case irconfig.ProtoUDP:
			pc, err := net.ListenPacket("udp", fwd.Listen)
			if err != nil {
				cleanupOnErr()
				b.mu.Unlock()
				return fmt.Errorf("bridge: listen udp %q (%s): %w", fwd.Listen, fwd.Name, err)
			}
			uf := newUDPForwarder(b, runCtx, fwd, pc)
			udpBounds = append(udpBounds, uf)
			boundAddrs[fwd.Name] = pc.LocalAddr().String()
		}
	}

	b.started = true
	b.ctx = runCtx
	b.cancel = cancel
	b.boundAddrs = boundAddrs
	b.tcpListens = make([]net.Listener, 0, len(tcpBounds))
	for _, tb := range tcpBounds {
		b.tcpListens = append(b.tcpListens, tb.ln)
	}
	b.udpForwards = udpBounds

	b.stopAfter = context.AfterFunc(runCtx, func() {
		b.closeSockets()
	})

	for _, tb := range tcpBounds {
		b.wg.Add(1)
		go b.serveTCP(runCtx, tb.fwd, tb.ln)
	}
	for _, uf := range udpBounds {
		b.wg.Add(1)
		go b.serveUDP(uf)
	}

	b.mu.Unlock()
	return nil
}

// Close stops all listeners, tears down active TCP and UDP sessions, and waits
// for all bridge goroutines to exit. Close is idempotent.
func (b *Bridge) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.wg.Wait()
		return nil
	}
	b.closed = true
	cancel := b.cancel
	stopAfter := b.stopAfter
	b.mu.Unlock()

	if stopAfter != nil {
		stopAfter()
	}
	if cancel != nil {
		cancel()
	}

	err := b.closeSockets()
	b.wg.Wait()
	return err
}

func (b *Bridge) closeSockets() error {
	b.mu.RLock()
	tcpListens := append([]net.Listener(nil), b.tcpListens...)
	udpForwards := append([]*udpForwarder(nil), b.udpForwards...)
	b.mu.RUnlock()

	var firstErr error
	recordErr := func(err error) {
		if err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}

	for _, ln := range tcpListens {
		recordErr(ln.Close())
	}
	for _, uf := range udpForwards {
		uf.closeAllEntries()
		recordErr(uf.pc.Close())
	}
	return firstErr
}

// ActiveConns returns the current count of active TCP connections plus active
// UDP NAT sessions.
func (b *Bridge) ActiveConns() int64 {
	return b.activeConns.Load()
}

// BoundAddrs returns a snapshot mapping each forward's Name to its actual bound
// listener address string (useful when binding ":0" ephemeral ports in tests).
func (b *Bridge) BoundAddrs() map[string]string {
	b.mu.RLock()
	defer b.mu.RUnlock()

	out := make(map[string]string, len(b.boundAddrs))
	for k, v := range b.boundAddrs {
		out[k] = v
	}
	return out
}
