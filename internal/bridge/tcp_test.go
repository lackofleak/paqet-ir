package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/irconfig"
)

func TestTCPHalfClosePropagation(t *testing.T) {
	requestPayload := []byte("client-request-before-half-close-0123456789")
	trailingResponse := make([]byte, 256*1024)
	if _, err := rand.Read(trailingResponse); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	// Backend TCP server waits for client EOF (CloseWrite), then writes large trailing response.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backendLn.Close()

	serverErrCh := make(chan error, 1)
	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer conn.Close()

		gotReq, err := io.ReadAll(conn)
		if err != nil {
			serverErrCh <- fmt.Errorf("server ReadAll: %w", err)
			return
		}
		if !bytes.Equal(gotReq, requestPayload) {
			serverErrCh <- fmt.Errorf("server request mismatch: got %d bytes, want %d", len(gotReq), len(requestPayload))
			return
		}

		// Delay slightly after observing client EOF to ensure bridge stays open
		// instead of prematurely closing both sockets (AUDIT.md #14).
		time.Sleep(30 * time.Millisecond)

		// Write trailing response in multiple chunks.
		const chunkSize = 16 * 1024
		for off := 0; off < len(trailingResponse); off += chunkSize {
			end := off + chunkSize
			if end > len(trailingResponse) {
				end = len(trailingResponse)
			}
			if _, err := conn.Write(trailingResponse[off:end]); err != nil {
				serverErrCh <- fmt.Errorf("server write chunk at %d: %w", off, err)
				return
			}
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		serverErrCh <- nil
	}()

	type openCall struct {
		proto  string
		target string
	}
	openCh := make(chan openCall, 1)
	opener := StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		openCh <- openCall{proto: proto, target: target}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target)
	})

	b, err := New([]irconfig.ForwardConfig{
		{Name: "tcp-hc", Protocol: "tcp", Listen: "127.0.0.1:0", Target: backendLn.Addr().String()},
	}, opener, Options{HalfCloseTimeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer b.Close()

	clientConn, err := net.Dial("tcp", b.BoundAddrs()["tcp-hc"])
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer clientConn.Close()

	if _, err := clientConn.Write(requestPayload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := clientConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	gotResp, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("client ReadAll: %v", err)
	}
	if !bytes.Equal(gotResp, trailingResponse) {
		t.Fatalf("client trailing response mismatch: got %d bytes, want %d bytes", len(gotResp), len(trailingResponse))
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("backend error: %v", err)
	}
	call := <-openCh
	if call.proto != irconfig.ProtoTCP || call.target != backendLn.Addr().String() {
		t.Fatalf("unexpected OpenStream args: proto=%q target=%q", call.proto, call.target)
	}

	waitForCondition(t, 2*time.Second, func() bool { return b.ActiveConns() == 0 }, "ActiveConns == 0")
}

// halfCloseSpyConn wraps a *net.TCPConn without exposing the concrete *net.TCPConn
// type, mimicking pool's halfCloseStream (custom net.Conn with CloseWrite() error).
type halfCloseSpyConn struct {
	net.Conn
	closeWriteCalls *atomic.Int64
}

func (c *halfCloseSpyConn) CloseWrite() error {
	c.closeWriteCalls.Add(1)
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func TestTCPHalfCloseCustomStreamConn(t *testing.T) {
	req := []byte("req-via-custom-half-close-stream")
	trailing := []byte("trailing-response-after-custom-CloseWrite")

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backendLn.Close()

	serverErrCh := make(chan error, 1)
	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer conn.Close()

		got, err := io.ReadAll(conn)
		if err != nil {
			serverErrCh <- err
			return
		}
		if !bytes.Equal(got, req) {
			serverErrCh <- fmt.Errorf("req mismatch: got %q, want %q", got, req)
			return
		}
		time.Sleep(25 * time.Millisecond)
		if _, err := conn.Write(trailing); err != nil {
			serverErrCh <- err
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		serverErrCh <- nil
	}()

	var closeWriteCalls atomic.Int64
	opener := StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		var d net.Dialer
		raw, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, err
		}
		return &halfCloseSpyConn{Conn: raw, closeWriteCalls: &closeWriteCalls}, nil
	})

	b, err := New([]irconfig.ForwardConfig{
		{Name: "tcp-custom", Protocol: "tcp", Listen: "127.0.0.1:0", Target: backendLn.Addr().String()},
	}, opener, Options{HalfCloseTimeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer b.Close()

	clientConn, err := net.Dial("tcp", b.BoundAddrs()["tcp-custom"])
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()

	if _, err := clientConn.Write(req); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := clientConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	got, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, trailing) {
		t.Fatalf("trailing mismatch: got %q, want %q", got, trailing)
	}
	if err := <-serverErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
	if closeWriteCalls.Load() < 1 {
		t.Fatalf("expected CloseWrite() to be invoked on custom stream net.Conn, got %d calls", closeWriteCalls.Load())
	}
	waitForCondition(t, 2*time.Second, func() bool { return b.ActiveConns() == 0 }, "ActiveConns == 0")
}

func TestTCPReverseHalfClosePropagation(t *testing.T) {
	serverBanner := []byte("server-banner-then-eof")
	clientTrailing := make([]byte, 64*1024)
	if _, err := rand.Read(clientTrailing); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backendLn.Close()

	serverErrCh := make(chan error, 1)
	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer conn.Close()

		if _, err := conn.Write(serverBanner); err != nil {
			serverErrCh <- err
			return
		}
		if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
			serverErrCh <- err
			return
		}

		got, err := io.ReadAll(conn)
		if err != nil {
			serverErrCh <- fmt.Errorf("server ReadAll trailing: %w", err)
			return
		}
		if !bytes.Equal(got, clientTrailing) {
			serverErrCh <- fmt.Errorf("client trailing mismatch: got %d, want %d", len(got), len(clientTrailing))
			return
		}
		serverErrCh <- nil
	}()

	opener := StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target)
	})

	b, err := New([]irconfig.ForwardConfig{
		{Name: "tcp-rev-hc", Protocol: "tcp", Listen: "127.0.0.1:0", Target: backendLn.Addr().String()},
	}, opener, Options{HalfCloseTimeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer b.Close()

	clientConn, err := net.Dial("tcp", b.BoundAddrs()["tcp-rev-hc"])
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer clientConn.Close()

	gotBanner, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("client ReadAll banner: %v", err)
	}
	if !bytes.Equal(gotBanner, serverBanner) {
		t.Fatalf("banner mismatch: got %q, want %q", gotBanner, serverBanner)
	}

	time.Sleep(20 * time.Millisecond)
	if _, err := clientConn.Write(clientTrailing); err != nil {
		t.Fatalf("client write trailing: %v", err)
	}
	if err := clientConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("backend error: %v", err)
	}
	waitForCondition(t, 2*time.Second, func() bool { return b.ActiveConns() == 0 }, "ActiveConns == 0")
}

func TestTCPHalfCloseTimeoutBoundsLeakedPeer(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backendLn.Close()

	releaseBackend := make(chan struct{})
	defer close(releaseBackend)

	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Drain client EOF, then intentionally stall without closing write side.
		_, _ = io.ReadAll(conn)
		<-releaseBackend
	}()

	opener := StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target)
	})

	b, err := New([]irconfig.ForwardConfig{
		{Name: "tcp-stall", Protocol: "tcp", Listen: "127.0.0.1:0", Target: backendLn.Addr().String()},
	}, opener, Options{HalfCloseTimeout: 120 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer b.Close()

	start := time.Now()
	clientConn, err := net.Dial("tcp", b.BoundAddrs()["tcp-stall"])
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := clientConn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	// Client read should unblock shortly after HalfCloseTimeout once bridge cleans up.
	_, _ = io.ReadAll(clientConn)
	elapsed := time.Since(start)
	if elapsed < 80*time.Millisecond {
		t.Fatalf("closed too early (%v), expected HalfCloseTimeout (~120ms)", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("half-open leak was not bounded by HalfCloseTimeout: elapsed %v", elapsed)
	}

	waitForCondition(t, 2*time.Second, func() bool { return b.ActiveConns() == 0 }, "ActiveConns == 0 after HalfCloseTimeout")
}

func TestTCPConcurrentStreamsAndGracefulShutdown(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backendLn.Close()

	var backendWG sync.WaitGroup
	go func() {
		for {
			conn, err := backendLn.Accept()
			if err != nil {
				return
			}
			backendWG.Add(1)
			go func(c net.Conn) {
				defer backendWG.Done()
				defer c.Close()
				_, _ = io.Copy(c, c)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(conn)
		}
	}()

	var opened atomic.Int64
	opener := StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		opened.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target)
	})

	b, err := New([]irconfig.ForwardConfig{
		{Name: "tcp-echo", Protocol: "tcp", Listen: "127.0.0.1:0", Target: backendLn.Addr().String()},
	}, opener, Options{HalfCloseTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	addr := b.BoundAddrs()["tcp-echo"]

	// 1. Run 20 concurrent short-lived TCP streams transferring random payloads.
	const numStreams = 20
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := make([]byte, 8*1024+id*137)
			if _, err := rand.Read(payload); err != nil {
				errCh <- err
				return
			}
			c, err := net.Dial("tcp", addr)
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()

			writeDone := make(chan error, 1)
			go func() {
				if _, err := c.Write(payload); err != nil {
					writeDone <- err
					return
				}
				writeDone <- c.(*net.TCPConn).CloseWrite()
			}()

			got, err := io.ReadAll(c)
			if err != nil {
				errCh <- fmt.Errorf("stream %d read: %w", id, err)
				return
			}
			if err := <-writeDone; err != nil {
				errCh <- fmt.Errorf("stream %d write: %w", id, err)
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("stream %d payload mismatch: got %d, want %d", id, len(got), len(payload))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent stream error: %v", err)
		}
	}
	if opened.Load() != numStreams {
		t.Fatalf("expected %d OpenStream calls, got %d", numStreams, opened.Load())
	}

	// 2. Open 5 long-lived idle connections and verify graceful Bridge.Close() tears them down cleanly.
	const idleCount = 5
	idleConns := make([]net.Conn, 0, idleCount)
	for i := 0; i < idleCount; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial idle %d: %v", i, err)
		}
		idleConns = append(idleConns, c)
	}
	defer func() {
		for _, c := range idleConns {
			_ = c.Close()
		}
	}()

	waitForCondition(t, 2*time.Second, func() bool { return b.ActiveConns() >= idleCount }, "ActiveConns >= idleCount")

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- b.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Bridge.Close() hung with active TCP streams")
	}

	if got := b.ActiveConns(); got != 0 {
		t.Fatalf("expected ActiveConns == 0 after Close, got %d", got)
	}

	// Verify idle client sockets observe closure promptly.
	for i, c := range idleConns {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		var one [1]byte
		_, err := c.Read(one[:])
		if err == nil {
			t.Fatalf("idle conn %d unexpectedly read bytes after Close", i)
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("idle conn %d did not close after Bridge.Close", i)
		}
	}

	_ = backendLn.Close()
	backendWG.Wait()
}

func TestTCPOpenStreamFailureClosesLocal(t *testing.T) {
	opener := StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		return nil, errors.New("tunnel unavailable")
	})

	b, err := New([]irconfig.ForwardConfig{
		{Name: "tcp-fail", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "127.0.0.1:9999"},
	}, opener, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer b.Close()

	c, err := net.Dial("tcp", b.BoundAddrs()["tcp-fail"])
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = c.Read(make([]byte, 16))
	if err == nil {
		t.Fatal("expected local conn to close when OpenStream fails")
	}

	waitForCondition(t, 2*time.Second, func() bool { return b.ActiveConns() == 0 }, "ActiveConns == 0")
}
