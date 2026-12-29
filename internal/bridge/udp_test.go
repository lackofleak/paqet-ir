package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/irconfig"
)

func TestDatagramFramingHelpers(t *testing.T) {
	// 1. Exact wire format check + round-trip across small, medium, and max sizes.
	sizes := []int{1, 17, 1200, 4096, MaxDatagramSize}
	for _, sz := range sizes {
		payload := make([]byte, sz)
		if _, err := rand.Read(payload); err != nil {
			t.Fatalf("rand.Read(%d): %v", sz, err)
		}

		var wire bytes.Buffer
		if err := WriteDatagram(&wire, payload); err != nil {
			t.Fatalf("WriteDatagram(%d): %v", sz, err)
		}
		raw := wire.Bytes()
		if len(raw) != 2+sz {
			t.Fatalf("wire len=%d, want %d", len(raw), 2+sz)
		}
		if gotLen := int(binary.BigEndian.Uint16(raw[:2])); gotLen != sz {
			t.Fatalf("wire big-endian prefix=%d, want %d", gotLen, sz)
		}

		readBuf := make([]byte, MaxDatagramSize)
		n, err := ReadDatagram(&wire, readBuf)
		if err != nil {
			t.Fatalf("ReadDatagram(%d): %v", sz, err)
		}
		if n != sz || !bytes.Equal(readBuf[:n], payload) {
			t.Fatalf("round-trip mismatch for size %d (got %d)", sz, n)
		}
	}

	// 2. Reject payload > 65535.
	tooBig := make([]byte, MaxDatagramSize+1)
	if err := WriteDatagram(io.Discard, tooBig); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("expected ErrDatagramTooLarge, got %v", err)
	}

	// 3. Zero-length frames are skipped as keepalive/no-op on ReadDatagram.
	var wire bytes.Buffer
	if err := WriteDatagram(&wire, nil); err != nil {
		t.Fatalf("WriteDatagram(nil): %v", err)
	}
	if err := WriteDatagram(&wire, []byte{}); err != nil {
		t.Fatalf("WriteDatagram(empty): %v", err)
	}
	want := []byte("after-keepalives")
	if err := WriteDatagram(&wire, want); err != nil {
		t.Fatalf("WriteDatagram(want): %v", err)
	}
	buf := make([]byte, 128)
	n, err := ReadDatagram(&wire, buf)
	if err != nil {
		t.Fatalf("ReadDatagram after keepalives: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("got %q, want %q", buf[:n], want)
	}

	// 4. Short buffer drains oversized frame and preserves alignment for next frame.
	wire.Reset()
	if err := WriteDatagram(&wire, []byte("0123456789")); err != nil {
		t.Fatalf("WriteDatagram oversized: %v", err)
	}
	if err := WriteDatagram(&wire, []byte("ok")); err != nil {
		t.Fatalf("WriteDatagram ok: %v", err)
	}
	smallBuf := make([]byte, 4)
	if _, err := ReadDatagram(&wire, smallBuf); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("expected io.ErrShortBuffer, got %v", err)
	}
	n, err = ReadDatagram(&wire, smallBuf)
	if err != nil {
		t.Fatalf("ReadDatagram next frame after short buffer: %v", err)
	}
	if string(smallBuf[:n]) != "ok" {
		t.Fatalf("expected %q after drain, got %q", "ok", string(smallBuf[:n]))
	}

	// 5. Truncated payload returns io.ErrUnexpectedEOF.
	truncated := bytes.NewBuffer([]byte{0x00, 0x05, 'a', 'b'})
	if _, err := ReadDatagram(truncated, buf); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
	}
}

func TestUDPBidirectionalRelayNATIsolationAndIdleExpiry(t *testing.T) {
	var (
		streamSeq    atomic.Int64
		openCount    atomic.Int64
		closedCount  atomic.Int64
		serverWG     sync.WaitGroup
		mu           sync.Mutex
		openedProtos []string
		openedTarget []string
	)

	opener := StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		id := streamSeq.Add(1)
		openCount.Add(1)
		mu.Lock()
		openedProtos = append(openedProtos, proto)
		openedTarget = append(openedTarget, target)
		mu.Unlock()

		clientSide, serverSide := net.Pipe()
		serverWG.Add(1)
		go func(streamID int64, s net.Conn) {
			defer serverWG.Done()
			defer func() {
				_ = s.Close()
				closedCount.Add(1)
			}()

			readBuf := make([]byte, MaxDatagramSize)
			for {
				n, err := ReadDatagram(s, readBuf)
				if err != nil {
					return
				}
				// Periodically inject a len==0 keepalive frame before the real reply
				// to verify the UDP reader ignores keepalives transparently.
				if err := WriteDatagram(s, nil); err != nil {
					return
				}
				reply := fmt.Sprintf("stream=%d:%s", streamID, string(readBuf[:n]))
				if err := WriteDatagram(s, []byte(reply)); err != nil {
					return
				}
			}
		}(id, serverSide)

		return clientSide, nil
	})

	const idleTimeout = 150 * time.Millisecond
	b, err := New([]irconfig.ForwardConfig{
		{Name: "udp-game", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:27015"},
	}, opener, Options{UDPIdleTimeout: idleTimeout})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer b.Close()

	bridgeAddr := b.BoundAddrs()["udp-game"]

	const numClients = 5
	const msgsPerClient = 10

	assignedStreamIDs := make([]string, numClients)
	var clientWG sync.WaitGroup
	errCh := make(chan error, numClients)

	for c := 0; c < numClients; c++ {
		clientWG.Add(1)
		go func(cid int) {
			defer clientWG.Done()
			conn, err := net.Dial("udp", bridgeAddr)
			if err != nil {
				errCh <- fmt.Errorf("client %d dial: %w", cid, err)
				return
			}
			defer conn.Close()

			var firstStreamTag string
			respBuf := make([]byte, 2048)

			for m := 0; m < msgsPerClient; m++ {
				payload := fmt.Sprintf("client-%d-msg-%d", cid, m)
				if _, err := conn.Write([]byte(payload)); err != nil {
					errCh <- fmt.Errorf("client %d write %d: %w", cid, m, err)
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := conn.Read(respBuf)
				if err != nil {
					errCh <- fmt.Errorf("client %d read %d: %w", cid, m, err)
					return
				}
				got := string(respBuf[:n])
				tag, body, ok := strings.Cut(got, ":")
				if !ok {
					errCh <- fmt.Errorf("client %d malformed reply %q", cid, got)
					return
				}
				if body != payload {
					errCh <- fmt.Errorf("client %d cross-talk/corruption: got %q, want %q", cid, body, payload)
					return
				}
				if firstStreamTag == "" {
					firstStreamTag = tag
				} else if tag != firstStreamTag {
					errCh <- fmt.Errorf("client %d NAT mapping changed mid-session: %q -> %q", cid, firstStreamTag, tag)
					return
				}
			}
			assignedStreamIDs[cid] = firstStreamTag
		}(c)
	}

	clientWG.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("UDP client error: %v", err)
		}
	}

	// Verify strict NAT isolation: each distinct UDP client got its own unique stream.
	seenTags := make(map[string]struct{}, numClients)
	for cid, tag := range assignedStreamIDs {
		if tag == "" {
			t.Fatalf("client %d did not receive a stream tag", cid)
		}
		if _, dup := seenTags[tag]; dup {
			t.Fatalf("NAT isolation violated: duplicate stream tag %q across clients (%v)", tag, assignedStreamIDs)
		}
		seenTags[tag] = struct{}{}
	}
	if got := openCount.Load(); got != numClients {
		t.Fatalf("expected %d UDP streams opened, got %d", numClients, got)
	}
	mu.Lock()
	for i := range openedProtos {
		if openedProtos[i] != irconfig.ProtoUDP || openedTarget[i] != "127.0.0.1:27015" {
			t.Fatalf("unexpected OpenStream[%d]: proto=%q target=%q", i, openedProtos[i], openedTarget[i])
		}
	}
	mu.Unlock()

	// Verify idle NAT expiry cleans up all 5 streams automatically after UDPIdleTimeout.
	waitForCondition(t, 2*time.Second, func() bool {
		return b.ActiveConns() == 0 && closedCount.Load() == numClients
	}, "all idle UDP NAT entries expired and closed")

	// Verify a fresh datagram after expiry lazily opens a brand-new stream.
	c, err := net.Dial("udp", bridgeAddr)
	if err != nil {
		t.Fatalf("post-expiry dial: %v", err)
	}
	defer c.Close()

	if _, err := c.Write([]byte("after-expiry")); err != nil {
		t.Fatalf("post-expiry write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 128)
	n, err := c.Read(resp)
	if err != nil {
		t.Fatalf("post-expiry read: %v", err)
	}
	if !strings.HasSuffix(string(resp[:n]), ":after-expiry") {
		t.Fatalf("unexpected post-expiry reply: %q", string(resp[:n]))
	}
	if openCount.Load() != numClients+1 {
		t.Fatalf("expected %d total streams after re-dial, got %d", numClients+1, openCount.Load())
	}

	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	serverWG.Wait()
	if b.ActiveConns() != 0 {
		t.Fatalf("expected ActiveConns == 0 after Close, got %d", b.ActiveConns())
	}
}

func TestUDPGracefulShutdownClosesActiveNATEntries(t *testing.T) {
	var closedStreams atomic.Int64
	var serverWG sync.WaitGroup

	opener := StreamOpenerFunc(func(ctx context.Context, proto, target string) (net.Conn, error) {
		clientSide, serverSide := net.Pipe()
		serverWG.Add(1)
		go func() {
			defer serverWG.Done()
			defer func() {
				_ = serverSide.Close()
				closedStreams.Add(1)
			}()
			buf := make([]byte, MaxDatagramSize)
			for {
				n, err := ReadDatagram(serverSide, buf)
				if err != nil {
					return
				}
				if err := WriteDatagram(serverSide, buf[:n]); err != nil {
					return
				}
			}
		}()
		return clientSide, nil
	})

	// Long idle timeout so teardown must come from Bridge.Close(), not reaper.
	b, err := New([]irconfig.ForwardConfig{
		{Name: "udp-shutdown", Protocol: "udp", Listen: "127.0.0.1:0", Target: "127.0.0.1:27016"},
	}, opener, Options{UDPIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	addr := b.BoundAddrs()["udp-shutdown"]
	const clients = 4
	for i := 0; i < clients; i++ {
		c, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		if _, err := c.Write([]byte("ping")); err != nil {
			_ = c.Close()
			t.Fatalf("write %d: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 32)
		if _, err := c.Read(buf); err != nil {
			_ = c.Close()
			t.Fatalf("read %d: %v", i, err)
		}
		_ = c.Close()
	}

	if got := b.ActiveConns(); got != clients {
		t.Fatalf("expected %d active UDP NAT entries, got %d", clients, got)
	}

	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	serverWG.Wait()

	if got := closedStreams.Load(); got != clients {
		t.Fatalf("expected %d closed UDP streams on shutdown, got %d", clients, got)
	}
	if got := b.ActiveConns(); got != 0 {
		t.Fatalf("expected ActiveConns == 0 after Close, got %d", got)
	}
}
