package wire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	kcp "github.com/xtaci/kcp-go/v5"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/tcpstate"
	"paqet/internal/stealth/tls13"
)

func TestCodec_IPv4AndIPv6HeaderFidelityAndControlSegments(t *testing.T) {
	srcMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02}
	buf := gopacket.NewSerializeBuffer()
	dec := NewSegmentDecoder()

	// 1. IPv4 SYN (zero payload!)
	k4 := tcpstate.NewFlowKey(netip.MustParseAddrPort("198.51.100.1:51234"), netip.MustParseAddrPort("203.0.113.1:443"))
	tcb4 := tcpstate.NewTCB(k4, tcpstate.TCBOptions{IfaceMTU: 1500})
	syn4 := tcb4.BuildSYN()

	frame4, err := EncodeEthernetSegment(buf, srcMAC, dstMAC, syn4)
	if err != nil {
		t.Fatalf("EncodeEthernetSegment IPv4 SYN: %v", err)
	}
	got4, err := dec.Decode(frame4)
	if err != nil {
		t.Fatalf("Decode IPv4 SYN: %v", err)
	}
	// Decoder returns receiver perspective: Local = dst, Remote = src.
	if got4.Local != k4.Remote || got4.Remote != k4.Local {
		t.Fatalf("IPv4 endpoint mismatch: got local=%v remote=%v", got4.Local, got4.Remote)
	}
	if !got4.Flags.SYN || got4.Flags.ACK || got4.Flags.ECE || got4.Flags.CWR || got4.Flags.NS {
		t.Fatalf("unexpected decoded IPv4 SYN flags: %+v", got4.Flags)
	}
	if got4.IPv4TOS != 0 || got4.IPv4TTL != 64 || !got4.IPv4DF || got4.IPv4ID != syn4.IPv4ID {
		t.Fatalf("unexpected decoded IPv4 header: TOS=%d TTL=%d DF=%v ID=%d", got4.IPv4TOS, got4.IPv4TTL, got4.IPv4DF, got4.IPv4ID)
	}
	if got4.MSS != 1460 || !got4.SACKOK || !got4.HasTS || got4.TSVal != syn4.TSVal || got4.TSEcr != 0 || got4.WScale != 7 {
		t.Fatalf("unexpected decoded IPv4 SYN options: %+v", got4)
	}

	// 2. IPv6 Data segment + pure ACK + FIN (all preserved, DSCP/TC=0, non-zero 20-bit FlowLabel)
	k6 := tcpstate.NewFlowKey(netip.MustParseAddrPort("[2001:db8::1]:52000"), netip.MustParseAddrPort("[2001:db8::2]:443"))
	tcb6 := tcpstate.NewTCB(k6, tcpstate.TCBOptions{IfaceMTU: 1500})
	syn6 := tcb6.BuildSYN()
	frame6Syn, err := EncodeEthernetSegment(buf, srcMAC, dstMAC, syn6)
	if err != nil {
		t.Fatalf("EncodeEthernetSegment IPv6 SYN: %v", err)
	}
	got6Syn, err := dec.Decode(frame6Syn)
	if err != nil {
		t.Fatalf("Decode IPv6 SYN: %v", err)
	}
	if got6Syn.IPv6TC != 0 || got6Syn.IPv6HopLim != 64 || got6Syn.IPv6Flow == 0 || got6Syn.IPv6Flow > 0x000FFFFF || got6Syn.MSS != 1440 {
		t.Fatalf("unexpected decoded IPv6 SYN: %+v", got6Syn)
	}

	fin6 := tcb6.BuildFIN()
	frame6Fin, err := EncodeEthernetSegment(buf, srcMAC, dstMAC, fin6)
	if err != nil {
		t.Fatalf("EncodeEthernetSegment IPv6 FIN: %v", err)
	}
	got6Fin, err := dec.Decode(frame6Fin)
	if err != nil {
		t.Fatalf("Decode IPv6 FIN (zero payload must NOT be dropped): %v", err)
	}
	if !got6Fin.Flags.FIN || !got6Fin.Flags.ACK || len(got6Fin.Payload) != 0 {
		t.Fatalf("unexpected decoded IPv6 FIN: %+v", got6Fin)
	}
}

// simWireEndpoint simulates one end of a lossy, GRO-coalescing L3/L4 Ethernet/IP/TCP wire
// without requiring root privileges or live NICs. Every packet actually passes through
// EncodeEthernetSegment and SegmentDecoder to exercise the real L2/L3/L4 codec too!
type simWireEndpoint struct {
	local      netip.AddrPort
	srcMAC     net.HardwareAddr
	dstMAC     net.HardwareAddr
	peer       *simWireEndpoint
	rxCh       chan tcpstate.Segment
	closed     atomic.Bool
	closeCh    chan struct{}
	closeOnce  sync.Once

	mu           sync.Mutex
	rng          *mrand.Rand
	dropRate     float64
	enableGRO    bool
	groPending   *tcpstate.Segment
	txCount      atomic.Uint64
	finCount     atomic.Uint64
	rstCount     atomic.Uint64
	groMerged    atomic.Uint64
	droppedCount atomic.Uint64
}

func newSimWirePair(clientAddr, serverAddr netip.AddrPort, dropRate float64, enableGRO bool) (*simWireEndpoint, *simWireEndpoint) {
	c := &simWireEndpoint{
		local:     clientAddr,
		srcMAC:    net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x01},
		dstMAC:    net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x02, 0x02},
		rxCh:      make(chan tcpstate.Segment, 4096),
		closeCh:   make(chan struct{}),
		rng:       mrand.New(mrand.NewSource(1337)),
		dropRate:  dropRate,
		enableGRO: enableGRO,
	}
	s := &simWireEndpoint{
		local:     serverAddr,
		srcMAC:    net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x02, 0x02},
		dstMAC:    net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x01},
		rxCh:      make(chan tcpstate.Segment, 4096),
		closeCh:   make(chan struct{}),
		rng:       mrand.New(mrand.NewSource(7331)),
		dropRate:  dropRate,
		enableGRO: enableGRO,
	}
	c.peer = s
	s.peer = c
	return c, s
}

func (e *simWireEndpoint) LocalAddr() netip.AddrPort { return e.local }

func (e *simWireEndpoint) Send(seg tcpstate.Segment) error {
	if e.closed.Load() {
		return tcpstate.ErrClosed
	}
	e.txCount.Add(1)
	if seg.Flags.FIN {
		e.finCount.Add(1)
	}
	if seg.Flags.RST {
		e.rstCount.Add(1)
	}

	// Exercise the real Ethernet+IP+TCP serializer & decoder on every packet!
	sbuf := gopacket.NewSerializeBuffer()
	frame, err := EncodeEthernetSegment(sbuf, e.srcMAC, e.dstMAC, seg)
	if err != nil {
		return err
	}
	decoded, err := NewSegmentDecoder().Decode(frame)
	if err != nil {
		return err
	}

	// Simulate packet loss on Data Mode payload segments (and occasional control segments).
	e.mu.Lock()
	drop := e.dropRate > 0 && len(decoded.Payload) > 0 && !decoded.Flags.SYN && !decoded.Flags.FIN && e.rng.Float64() < e.dropRate
	if drop {
		e.droppedCount.Add(1)
		// Flush any pending GRO segment before dropping this one so sequence stays realistic.
		var flush *tcpstate.Segment
		if e.groPending != nil {
			flush = e.groPending
			e.groPending = nil
		}
		e.mu.Unlock()
		if flush != nil {
			e.deliverToPeer(*flush)
		}
		return nil
	}

	// Simulate Linux virtio_net GRO coalescing: coalesce 2-3 contiguous TLS AppData segments
	// into a single large TCP payload with the first segment's Seq!
	if e.enableGRO && len(decoded.Payload) >= 5 && decoded.Payload[0] == 0x17 && !decoded.Flags.SYN && !decoded.Flags.FIN {
		if e.groPending != nil &&
			e.groPending.Local == decoded.Local &&
			e.groPending.Remote == decoded.Remote &&
			e.groPending.Seq+uint32(len(e.groPending.Payload)) == decoded.Seq &&
			len(e.groPending.Payload)+len(decoded.Payload) <= 4200 {
			e.groPending.Payload = append(e.groPending.Payload, decoded.Payload...)
			e.groPending.Ack = decoded.Ack
			e.groPending.TSVal = decoded.TSVal
			e.groPending.TSEcr = decoded.TSEcr
			merged := *e.groPending
			e.groPending = nil
			e.groMerged.Add(1)
			e.mu.Unlock()
			e.deliverToPeer(merged)
			return nil
		}
		// Hold this segment briefly to coalesce with the next one if it arrives soon,
		// or flush any previous pending segment first.
		var flush *tcpstate.Segment
		if e.groPending != nil {
			flush = e.groPending
		}
		cp := decoded.Clone()
		e.groPending = &cp
		e.mu.Unlock()
		if flush != nil {
			e.deliverToPeer(*flush)
		}
		// Schedule a tiny 1ms flush timer so tail packets are never delayed.
		go func(expectedSeq uint32) {
			time.Sleep(time.Millisecond)
			e.mu.Lock()
			var due *tcpstate.Segment
			if e.groPending != nil && e.groPending.Seq == expectedSeq {
				due = e.groPending
				e.groPending = nil
			}
			e.mu.Unlock()
			if due != nil {
				e.deliverToPeer(*due)
			}
		}(cp.Seq)
		return nil
	}

	var flush *tcpstate.Segment
	if e.groPending != nil {
		flush = e.groPending
		e.groPending = nil
	}
	e.mu.Unlock()

	if flush != nil {
		e.deliverToPeer(*flush)
	}
	e.deliverToPeer(decoded)
	return nil
}

func (e *simWireEndpoint) deliverToPeer(seg tcpstate.Segment) {
	if e.peer == nil || e.peer.closed.Load() {
		return
	}
	select {
	case e.peer.rxCh <- seg:
	default:
	}
}

func (e *simWireEndpoint) Recv(ctx context.Context) (tcpstate.Segment, error) {
	select {
	case seg := <-e.rxCh:
		return seg, nil
	case <-e.closeCh:
		return tcpstate.Segment{}, tcpstate.ErrClosed
	case <-ctx.Done():
		return tcpstate.Segment{}, ctx.Err()
	}
}

func (e *simWireEndpoint) Close() error {
	e.closed.Store(true)
	e.closeOnce.Do(func() { close(e.closeCh) })
	return nil
}

func generateWireTestCert(t *testing.T, sni string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(4242),
		Subject:               pkix.Name{CommonName: sni},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{sni},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return cert, pool
}

func TestE2E_StealthPacketConn_KCP_BidirectionalMultiMB_LossyGRO(t *testing.T) {
	families := []struct {
		name       string
		iranAddr   netip.AddrPort
		kharejAddr netip.AddrPort
		kcpMTU     int
	}{
		{
			name:       "IPv4",
			iranAddr:   netip.MustParseAddrPort("198.51.100.10:54321"),
			kharejAddr: netip.MustParseAddrPort("203.0.113.20:443"),
			kcpMTU:     1320,
		},
		{
			name:       "IPv6",
			iranAddr:   netip.MustParseAddrPort("[2001:db8:1::10]:54322"),
			kharejAddr: netip.MustParseAddrPort("[2001:db8:2::20]:443"),
			kcpMTU:     1200,
		},
	}

	for _, fam := range families {
		t.Run(fam.name, func(t *testing.T) {
			runE2EKCPTransfer(t, fam.iranAddr, fam.kharejAddr, fam.kcpMTU)
		})
	}
}

func runE2EKCPTransfer(t *testing.T, iranAddr, kharejAddr netip.AddrPort, kcpMTU int) {
	const sni = "tunnel.example.test"
	cert, rootPool := generateWireTestCert(t, sni)
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)

	// Simulate 4% packet loss + active GRO coalescing across the real Ethernet/IP/TCP codec!
	iranWire, kharejWire := newSimWirePair(iranAddr, kharejAddr, 0.04, true)

	hsOpts := tcpstate.HandshakeConnOptions{
		InitialRTO: 40 * time.Millisecond,
		MaxRTO:     300 * time.Millisecond,
		DelayedAck: 15 * time.Millisecond,
	}

	serverPktConn, err := NewServerStealthPacketConn(kharejWire, ServerConnOptions{
		IfaceMTU: 1500,
		TLS: tls13.ServerOptions{
			PSK:          psk,
			ReplayWindow: 60 * time.Second,
			ReplayCache:  tls13.NewReplayCache(256),
			GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return &cert, nil
			},
		},
		HandshakeOpts:     hsOpts,
		InitialPadPackets: 8,
		PadMinBytes:       32,
		PadMaxBytes:       128,
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}
	if serverPktConn.LocalAddr() == nil {
		t.Fatalf("ServerStealthPacketConn.LocalAddr() must be non-nil")
	}

	// Start real kcp.ServeConn with BlockCrypt = nil (AEAD handled exclusively by Phase 2 record layer!).
	kcpListener, err := kcp.ServeConn(nil, 0, 0, serverPktConn)
	if err != nil {
		t.Fatalf("kcp.ServeConn: %v", err)
	}
	defer kcpListener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Dial Iran StealthPacketConn -> real Shadow TCP + uTLS 1.3 handshake + atomic Data Mode handoff.
	clientPktConn, err := DialStealthPacketConn(ctx, iranWire, ClientConnOptions{
		RemoteAddr: kharejAddr,
		IfaceMTU:   1500,
		TLS: tls13.ClientOptions{
			SNI:         sni,
			Fingerprint: "chrome",
			PSK:         psk,
			RootCAs:     rootPool,
		},
		HandshakeOpts:     hsOpts,
		InitialPadPackets: 8,
		PadMinBytes:       32,
		PadMaxBytes:       128,
	})
	if err != nil {
		t.Fatalf("DialStealthPacketConn: %v", err)
	}
	if clientPktConn.LocalAddr() == nil {
		t.Fatalf("Client StealthPacketConn.LocalAddr() must be non-nil")
	}

	// Start real kcp.NewConn with BlockCrypt = nil!
	kcpClient, err := kcp.NewConn(kharejAddr.String(), nil, 0, 0, clientPktConn)
	if err != nil {
		t.Fatalf("kcp.NewConn: %v", err)
	}
	kcpClient.SetStreamMode(true)
	kcpClient.SetWriteDelay(false)
	kcpClient.SetNoDelay(1, 10, 2, 1)
	kcpClient.SetWindowSize(512, 512)
	kcpClient.SetMtu(kcpMTU)

	// Transfer 2 MiB in BOTH directions concurrently (4 MiB total)!
	const transferSize = 2 * 1024 * 1024
	clientData := make([]byte, transferSize)
	serverData := make([]byte, transferSize)
	_, _ = rand.Read(clientData)
	_, _ = rand.Read(serverData)
	clientWantHash := sha256.Sum256(clientData)
	serverWantHash := sha256.Sum256(serverData)

	errCh := make(chan error, 4)
	doneTransfer := make(chan struct{})

	// Accept KCP session on Kharej and transfer both directions.
	go func() {
		srvSess, err := kcpListener.AcceptKCP()
		if err != nil {
			errCh <- err
			return
		}
		defer srvSess.Close()
		srvSess.SetStreamMode(true)
		srvSess.SetWriteDelay(false)
		srvSess.SetNoDelay(1, 10, 2, 1)
		srvSess.SetWindowSize(512, 512)
		srvSess.SetMtu(kcpMTU)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			h := sha256.New()
			if _, err := io.CopyN(h, srvSess, transferSize); err != nil {
				errCh <- err
				return
			}
			var got [32]byte
			copy(got[:], h.Sum(nil))
			if got != clientWantHash {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			errCh <- nil
		}()
		go func() {
			defer wg.Done()
			if _, err := io.Copy(srvSess, bytes.NewReader(serverData)); err != nil {
				errCh <- err
				return
			}
			errCh <- nil
		}()
		wg.Wait()
		// Keep srvSess alive until the client finishes receiving all KCP retransmits.
		<-doneTransfer
	}()

	// Client write + read concurrently.
	go func() {
		if _, err := io.Copy(kcpClient, bytes.NewReader(clientData)); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	go func() {
		h := sha256.New()
		if _, err := io.CopyN(h, kcpClient, transferSize); err != nil {
			errCh <- err
			return
		}
		var got [32]byte
		copy(got[:], h.Sum(nil))
		if got != serverWantHash {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		errCh <- nil
	}()

	for i := 0; i < 4; i++ {
		select {
		case err := <-errCh:
			if err != nil {
				close(doneTransfer)
				t.Fatalf("E2E KCP transfer error: %v", err)
			}
		case <-ctx.Done():
			close(doneTransfer)
			t.Fatalf("E2E KCP transfer timed out: %v", ctx.Err())
		}
	}
	close(doneTransfer)

	// Clean FIN shutdown.
	_ = kcpClient.Close()
	_ = clientPktConn.Close()
	time.Sleep(50 * time.Millisecond)
	_ = serverPktConn.Close()

	if iranWire.finCount.Load() == 0 {
		t.Fatalf("expected graceful FIN emitted on shutdown, got 0 FINs")
	}
	if iranWire.rstCount.Load() != 0 || kharejWire.rstCount.Load() != 0 {
		t.Fatalf("stealth stack must NEVER emit RST: iran=%d kharej=%d", iranWire.rstCount.Load(), kharejWire.rstCount.Load())
	}
	if iranWire.groMerged.Load() == 0 && kharejWire.groMerged.Load() == 0 {
		t.Fatalf("expected GRO coalescing events > 0 during multi-MB transfer")
	}
	t.Logf("E2E KCP 4 MiB bidirectional transfer verified! tx=(%d,%d) drops=(%d,%d) groMerged=(%d,%d) fins=(%d,%d) rsts=(%d,%d)",
		iranWire.txCount.Load(), kharejWire.txCount.Load(),
		iranWire.droppedCount.Load(), kharejWire.droppedCount.Load(),
		iranWire.groMerged.Load(), kharejWire.groMerged.Load(),
		iranWire.finCount.Load(), kharejWire.finCount.Load(),
		iranWire.rstCount.Load(), kharejWire.rstCount.Load(),
	)
}

func TestE2E_ServerStealthPacketConn_ActiveProberOverShadowTCP(t *testing.T) {
	const sni = "caddy.example.test"
	cert, rootPool := generateWireTestCert(t, sni)
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)

	// Start a mock Caddy HTTPS decoy backend on localhost.
	const wantBody = "HELLO FROM SHADOW TCP DECOY"
	decoy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, wantBody)
	}))
	decoy.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	decoy.StartTLS()
	defer decoy.Close()

	proberAddr := netip.MustParseAddrPort("198.51.100.99:49999")
	kharejAddr := netip.MustParseAddrPort("203.0.113.20:443")
	proberWire, kharejWire := newSimWirePair(proberAddr, kharejAddr, 0, false)

	hsOpts := tcpstate.HandshakeConnOptions{
		InitialRTO: 40 * time.Millisecond,
		MaxRTO:     200 * time.Millisecond,
		DelayedAck: 15 * time.Millisecond,
	}

	serverPktConn, err := NewServerStealthPacketConn(kharejWire, ServerConnOptions{
		IfaceMTU: 1500,
		TLS: tls13.ServerOptions{
			PSK:          psk,
			ReplayWindow: 60 * time.Second,
			ReplayCache:  tls13.NewReplayCache(128),
			GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return &cert, nil
			},
			FallbackAddr: decoy.Listener.Addr().String(),
		},
		HandshakeOpts: hsOpts,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer serverPktConn.Close()

	// Prober opens a standard Shadow TCP connection + standard crypto/tls.Client (NO PSK!).
	key := tcpstate.NewFlowKey(proberAddr, kharejAddr)
	proberTCB := tcpstate.NewTCB(key, tcpstate.TCBOptions{IfaceMTU: 1500})
	proberHS := tcpstate.NewHandshakeConn(proberTCB, proberWire.Send, hsOpts)
	defer proberHS.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		for {
			seg, err := proberWire.Recv(ctx)
			if err != nil {
				return
			}
			proberHS.Deliver(seg)
		}
	}()

	if err := proberHS.DialHandshake(ctx); err != nil {
		t.Fatalf("prober Shadow TCP handshake failed: %v", err)
	}

	proberTLS := tls.Client(proberHS, &tls.Config{ServerName: sni, RootCAs: rootPool})
	if err := proberTLS.HandshakeContext(ctx); err != nil {
		t.Fatalf("prober TLS handshake with decoy failed: %v", err)
	}
	if _, err := io.WriteString(proberTLS, "GET / HTTP/1.1\r\nHost: "+sni+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(proberTLS), nil)
	if err != nil {
		t.Fatalf("prober read decoy HTTP response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = proberTLS.Close()
	_ = proberWire.Close()

	if resp.StatusCode != http.StatusOK || string(body) != wantBody {
		t.Fatalf("prober decoy mismatch: status=%d body=%q", resp.StatusCode, string(body))
	}
	if serverPktConn.ActiveFlowCount() != 0 {
		t.Fatalf("prober must NOT enter authenticated Data Mode; activeFlows=%d", serverPktConn.ActiveFlowCount())
	}
	if kharejWire.rstCount.Load() != 0 {
		t.Fatalf("prober fallback must NEVER emit RST")
	}
}

type hookTransport struct {
	RawTransport
	onSend func(seg tcpstate.Segment) (drop bool)
}

func (h *hookTransport) Send(seg tcpstate.Segment) error {
	if h.onSend != nil && h.onSend(seg) {
		return nil
	}
	return h.RawTransport.Send(seg)
}

func TestStatelessPSK_X25519PFS_LostConfirmRetryAndTLSAppDataWrapper(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)

	iranAddr := netip.MustParseAddrPort("198.51.100.33:55111")
	kharejAddr := netip.MustParseAddrPort("203.0.113.44:443")
	iranWire, kharejWire := newSimWirePair(iranAddr, kharejAddr, 0, false)

	var (
		initCount          atomic.Int32
		initValidAppData   atomic.Bool
		confirmCount       atomic.Int32
		confirmFirstSeq    atomic.Uint32
		confirmSecondSeq   atomic.Uint32
		confirmValidHeader atomic.Bool
	)

	iranHook := &hookTransport{
		RawTransport: iranWire,
		onSend: func(seg tcpstate.Segment) bool {
			if seg.Flags.SYN {
				t.Errorf("stateless_psk must never send SYN")
			}
			if len(seg.Payload) >= 5 && initCount.Add(1) == 1 {
				bodyLen := int(binary.BigEndian.Uint16(seg.Payload[3:5]))
				if seg.Payload[0] == 0x17 && seg.Payload[1] == 0x03 && seg.Payload[2] == 0x03 && bodyLen == len(seg.Payload)-5 {
					initValidAppData.Store(true)
				}
			}
			return false
		},
	}

	// Drop the FIRST server-confirm segment so the client must retransmit its 0-RTT init
	// and receive the server's exact retransmitted X25519 S_pub confirm record.
	kharejHook := &hookTransport{
		RawTransport: kharejWire,
		onSend: func(seg tcpstate.Segment) bool {
			if len(seg.Payload) >= 5 {
				n := confirmCount.Add(1)
				if n == 1 {
					confirmFirstSeq.Store(seg.Seq)
					bodyLen := int(binary.BigEndian.Uint16(seg.Payload[3:5]))
					if seg.Payload[0] == 0x17 && seg.Payload[1] == 0x03 && seg.Payload[2] == 0x03 && bodyLen == len(seg.Payload)-5 {
						confirmValidHeader.Store(true)
					}
					return true // simulate lost first server-confirm!
				}
				if n == 2 {
					confirmSecondSeq.Store(seg.Seq)
				}
			}
			return false
		},
	}

	serverPktConn, err := NewServerStealthPacketConn(kharejHook, ServerConnOptions{
		IfaceMTU:    1500,
		StealthMode: irconfig.StealthModeStatelessPSK,
		TLS: tls13.ServerOptions{
			PSK:          psk,
			ReplayWindow: 60 * time.Second,
			ReplayCache:  tls13.NewReplayCache(64),
		},
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}
	defer serverPktConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clientPktConn, err := DialStealthPacketConn(ctx, iranHook, ClientConnOptions{
		RemoteAddr:             kharejAddr,
		IfaceMTU:               1500,
		StealthMode:            irconfig.StealthModeStatelessPSK,
		StatelessRetryInterval: 30 * time.Millisecond,
		HandshakeTimeout:       3 * time.Second,
		TLS: tls13.ClientOptions{
			PSK: psk,
		},
	})
	if err != nil {
		t.Fatalf("DialStealthPacketConn(stateless_psk) after lost confirm: %v", err)
	}
	defer clientPktConn.Close()

	if !initValidAppData.Load() {
		t.Fatal("0-RTT init packet was not wrapped in 5-byte TLS 1.3 AppData header")
	}
	if !confirmValidHeader.Load() {
		t.Fatal("server-confirm packet was not wrapped in 5-byte TLS 1.3 AppData header")
	}
	if confirmCount.Load() < 2 {
		t.Fatalf("expected >= 2 server-confirm sends after dropping first, got %d", confirmCount.Load())
	}
	if confirmFirstSeq.Load() != confirmSecondSeq.Load() {
		t.Fatalf("retransmitted confirm must keep original seq: first=%d second=%d", confirmFirstSeq.Load(), confirmSecondSeq.Load())
	}

	// Verify bidirectional AEAD Data Mode exchange using the X25519 PFS keys.
	c2sMsg := []byte("hello-pfs-stateless-c2s")
	if _, err := clientPktConn.WriteTo(c2sMsg, net.UDPAddrFromAddrPort(kharejAddr)); err != nil {
		t.Fatalf("client WriteTo: %v", err)
	}
	_ = serverPktConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, from, err := serverPktConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("server ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], c2sMsg) {
		t.Fatalf("c2s mismatch: got %q want %q", buf[:n], c2sMsg)
	}

	s2cMsg := []byte("hello-pfs-stateless-s2c")
	if _, err := serverPktConn.WriteTo(s2cMsg, from); err != nil {
		t.Fatalf("server WriteTo: %v", err)
	}
	_ = clientPktConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = clientPktConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], s2cMsg) {
		t.Fatalf("s2c mismatch: got %q want %q", buf[:n], s2cMsg)
	}
	if iranWire.rstCount.Load() != 0 || kharejWire.rstCount.Load() != 0 {
		t.Fatalf("stateless_psk must never emit RST")
	}
}

func TestServerStealthPacketConn_IdleFlowEvictionAndMaxActiveFlows(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)

	kharejAddr := netip.MustParseAddrPort("203.0.113.50:443")

	// Multi-client in-memory hub for testing multiple concurrent flows on one server.
	type hubClient struct {
		local     netip.AddrPort
		rxCh      chan tcpstate.Segment
		srvRxCh   chan tcpstate.Segment
		closed    atomic.Bool
		closeCh   chan struct{}
		closeOnce sync.Once
	}
	srvRxCh := make(chan tcpstate.Segment, 512)
	var mu sync.RWMutex
	clients := make(map[netip.AddrPort]*hubClient)

	srvCloseCh := make(chan struct{})
	var srvClosed atomic.Bool
	srvTransport := &funcTransport{
		local: kharejAddr,
		send: func(seg tcpstate.Segment) error {
			mu.RLock()
			cli := clients[seg.Remote]
			mu.RUnlock()
			if cli != nil && !cli.closed.Load() {
				rx := seg.Clone()
				rx.Local, rx.Remote = seg.Remote, seg.Local
				select {
				case cli.rxCh <- rx:
				default:
				}
			}
			return nil
		},
		recv: func(ctx context.Context) (tcpstate.Segment, error) {
			select {
			case seg := <-srvRxCh:
				return seg, nil
			case <-srvCloseCh:
				return tcpstate.Segment{}, tcpstate.ErrClosed
			case <-ctx.Done():
				return tcpstate.Segment{}, ctx.Err()
			}
		},
		closeFn: func() error {
			if !srvClosed.Swap(true) {
				close(srvCloseCh)
			}
			return nil
		},
	}

	dialClient := func(port uint16) (*StealthPacketConn, netip.AddrPort) {
		ap := netip.MustParseAddrPort("198.51.100.88:0")
		ap = netip.AddrPortFrom(ap.Addr(), port)
		hc := &hubClient{
			local:   ap,
			rxCh:    make(chan tcpstate.Segment, 128),
			srvRxCh: srvRxCh,
			closeCh: make(chan struct{}),
		}
		mu.Lock()
		clients[ap] = hc
		mu.Unlock()
		tr := &funcTransport{
			local: ap,
			send: func(seg tcpstate.Segment) error {
				rx := seg.Clone()
				rx.Local, rx.Remote = seg.Remote, seg.Local
				select {
				case srvRxCh <- rx:
				default:
				}
				return nil
			},
			recv: func(ctx context.Context) (tcpstate.Segment, error) {
				select {
				case seg := <-hc.rxCh:
					return seg, nil
				case <-hc.closeCh:
					return tcpstate.Segment{}, tcpstate.ErrClosed
				case <-ctx.Done():
					return tcpstate.Segment{}, ctx.Err()
				}
			},
			closeFn: func() error {
				hc.closed.Store(true)
				hc.closeOnce.Do(func() { close(hc.closeCh) })
				return nil
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := DialStealthPacketConn(ctx, tr, ClientConnOptions{
			RemoteAddr:             kharejAddr,
			IfaceMTU:               1500,
			StealthMode:            irconfig.StealthModeStatelessPSK,
			StatelessRetryInterval: 30 * time.Millisecond,
			TLS:                    tls13.ClientOptions{PSK: psk},
		})
		if err != nil {
			t.Fatalf("dialClient(%d): %v", port, err)
		}
		return conn, ap
	}

	serverPktConn, err := NewServerStealthPacketConn(srvTransport, ServerConnOptions{
		IfaceMTU:              1500,
		StealthMode:           irconfig.StealthModeStatelessPSK,
		MaxActiveFlows:        2,
		ServerFlowIdleTimeout: 120 * time.Millisecond,
		TLS: tls13.ServerOptions{
			PSK:          psk,
			ReplayWindow: 60 * time.Second,
			ReplayCache:  tls13.NewReplayCache(64),
		},
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}
	defer serverPktConn.Close()

	// Verify MaxActiveFlows=2 bounds concurrent active flows (3rd flow evicts oldest-idle).
	c1, ap1 := dialClient(51001)
	defer c1.Close()
	time.Sleep(15 * time.Millisecond)
	c2, ap2 := dialClient(51002)
	defer c2.Close()
	if got := serverPktConn.ActiveFlowCount(); got != 2 {
		t.Fatalf("expected 2 active flows, got %d", got)
	}
	time.Sleep(15 * time.Millisecond)
	c3, ap3 := dialClient(51003)
	defer c3.Close()
	if got := serverPktConn.ActiveFlowCount(); got != 2 {
		t.Fatalf("MaxActiveFlows=2 violated: ActiveFlowCount=%d", got)
	}
	if serverPktConn.MaxKCPPayload(ap1) != 0 {
		t.Fatalf("expected oldest flow %s to be evicted when MaxActiveFlows exceeded", ap1)
	}
	if serverPktConn.MaxKCPPayload(ap2) == 0 || serverPktConn.MaxKCPPayload(ap3) == 0 {
		t.Fatalf("expected newer flows %s and %s to remain active", ap2, ap3)
	}

	// Verify ServerFlowIdleTimeout evicts remaining idle flows in delayedAckLoop().
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && serverPktConn.ActiveFlowCount() > 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got := serverPktConn.ActiveFlowCount(); got != 0 {
		t.Fatalf("expected all idle flows to be evicted after ServerFlowIdleTimeout, got %d", got)
	}
	if serverPktConn.MaxKCPPayload(ap2) != 0 || serverPktConn.MaxKCPPayload(ap3) != 0 {
		t.Fatalf("expected evicted flows to report MaxKCPPayload == 0 for ServerRunner.reapLoop")
	}
}

func TestStealthPacketConn_AsyncAckDecoupling(t *testing.T) {
	psk := make([]byte, tls13.PSKLen)
	_, _ = rand.Read(psk)

	iranAddr := netip.MustParseAddrPort("198.51.100.70:55222")
	kharejAddr := netip.MustParseAddrPort("203.0.113.70:443")
	iranWire, kharejWire := newSimWirePair(iranAddr, kharejAddr, 0, false)

	var pureAckCount atomic.Int32
	kharejHook := &hookTransport{
		RawTransport: kharejWire,
		onSend: func(seg tcpstate.Segment) bool {
			if seg.Flags.ACK && !seg.Flags.SYN && !seg.Flags.FIN && len(seg.Payload) == 0 {
				pureAckCount.Add(1)
			}
			return false
		},
	}

	serverPktConn, err := NewServerStealthPacketConn(kharejHook, ServerConnOptions{
		IfaceMTU:    1500,
		StealthMode: irconfig.StealthModeStatelessPSK,
		TLS: tls13.ServerOptions{
			PSK:          psk,
			ReplayWindow: 60 * time.Second,
			ReplayCache:  tls13.NewReplayCache(64),
		},
	})
	if err != nil {
		t.Fatalf("NewServerStealthPacketConn: %v", err)
	}
	defer serverPktConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	clientPktConn, err := DialStealthPacketConn(ctx, iranWire, ClientConnOptions{
		RemoteAddr:             kharejAddr,
		IfaceMTU:               1500,
		StealthMode:            irconfig.StealthModeStatelessPSK,
		StatelessRetryInterval: 30 * time.Millisecond,
		TLS:                    tls13.ClientOptions{PSK: psk},
	})
	if err != nil {
		t.Fatalf("DialStealthPacketConn: %v", err)
	}
	defer clientPktConn.Close()

	// Send DataModeAckSegments (16) packets unilaterally from Iran -> Kharej.
	// handleDataSegment schedules an async pure ACK via ackPending + ackWakeCh.
	dst := net.UDPAddrFromAddrPort(kharejAddr)
	for i := 0; i < tcpstate.DataModeAckSegments; i++ {
		if _, err := clientPktConn.WriteTo([]byte("unidirectional-burst-pkt"), dst); err != nil {
			t.Fatalf("WriteTo[%d]: %v", i, err)
		}
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && pureAckCount.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if pureAckCount.Load() == 0 {
		t.Fatalf("expected async pure ACK from delayedAckLoop after %d segments", tcpstate.DataModeAckSegments)
	}
}

type funcTransport struct {
	local   netip.AddrPort
	send    func(tcpstate.Segment) error
	recv    func(context.Context) (tcpstate.Segment, error)
	closeFn func() error
}

func (f *funcTransport) LocalAddr() netip.AddrPort { return f.local }
func (f *funcTransport) Send(seg tcpstate.Segment) error {
	return f.send(seg)
}
func (f *funcTransport) Recv(ctx context.Context) (tcpstate.Segment, error) {
	return f.recv(ctx)
}
func (f *funcTransport) Close() error {
	return f.closeFn()
}
