package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"paqet/internal/irconfig"
)

var tcpCopyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyBufSize)
		return &buf
	},
}

type closeWriter interface {
	CloseWrite() error
}

func tryCloseWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func (b *Bridge) serveTCP(ctx context.Context, fwd irconfig.ForwardConfig, ln net.Listener) {
	defer b.wg.Done()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient accept error (e.g. EMFILE): brief backoff without spinning.
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Millisecond):
				continue
			}
		}

		b.wg.Add(1)
		b.activeConns.Add(1)
		go func(local net.Conn) {
			defer b.wg.Done()
			defer b.activeConns.Add(-1)
			b.handleTCPConn(ctx, fwd, local)
		}(conn)
	}
}

func (b *Bridge) handleTCPConn(ctx context.Context, fwd irconfig.ForwardConfig, local net.Conn) {
	openCtx, cancel := context.WithTimeout(ctx, b.opts.OpenStreamTimeout)
	stream, err := b.opener.OpenStream(openCtx, irconfig.ProtoTCP, fwd.Target)
	cancel()
	if err != nil {
		_ = local.Close()
		return
	}

	relayBidirectional(ctx, local, stream, b.opts.HalfCloseTimeout)
}

type relayDir uint8

const (
	dirLocalToStream relayDir = iota
	dirStreamToLocal
)

type relayResult struct {
	dir relayDir
	err error
}

// relayBidirectional copies bytes in both directions between local and stream,
// propagating TCP half-close (CloseWrite) when either direction finishes and
// bounding the remaining direction with halfCloseTimeout so trailing responses
// complete cleanly without leaking half-open connections forever.
// Both connections are closed only after both copy goroutines have exited.
func relayBidirectional(ctx context.Context, local, stream net.Conn, halfCloseTimeout time.Duration) {
	doneCh := make(chan relayResult, 2)

	copyDir := func(dir relayDir, dst, src net.Conn) {
		bufPtr := tcpCopyBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bufPtr)
		tcpCopyBufPool.Put(bufPtr)

		// Propagate half-close to dst without tearing down its read side.
		tryCloseWrite(dst)
		doneCh <- relayResult{dir: dir, err: err}
	}

	go copyDir(dirLocalToStream, stream, local)
	go copyDir(dirStreamToLocal, local, stream)

	var first relayResult
	select {
	case first = <-doneCh:
	case <-ctx.Done():
		_ = local.Close()
		_ = stream.Close()
		<-doneCh
		<-doneCh
		return
	}

	// Bound the remaining half-open direction with HalfCloseTimeout so
	// legitimate trailing responses finish cleanly while stalled peers cannot
	// leak goroutines indefinitely.
	if halfCloseTimeout > 0 {
		deadline := time.Now().Add(halfCloseTimeout)
		if first.dir == dirLocalToStream {
			// Remaining direction: stream -> local
			_ = stream.SetReadDeadline(deadline)
			_ = local.SetWriteDeadline(deadline)
		} else {
			// Remaining direction: local -> stream
			_ = local.SetReadDeadline(deadline)
			_ = stream.SetWriteDeadline(deadline)
		}
	}

	select {
	case <-doneCh:
	case <-ctx.Done():
		_ = local.Close()
		_ = stream.Close()
		<-doneCh
		return
	}

	_ = local.Close()
	_ = stream.Close()
}
