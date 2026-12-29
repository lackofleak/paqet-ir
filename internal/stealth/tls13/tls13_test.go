package tls13

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestCert(t *testing.T, dnsName string, serial int64) (certPEM, keyPEM []byte, cert tls.Certificate, rootPool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("parse keypair: %v", err)
	}
	rootPool = x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(certPEM) {
		t.Fatalf("append cert to root pool failed")
	}
	return certPEM, keyPEM, cert, rootPool
}

func randomPSK(t *testing.T) []byte {
	t.Helper()
	psk := make([]byte, PSKLen)
	if _, err := rand.Read(psk); err != nil {
		t.Fatalf("rand PSK: %v", err)
	}
	return psk
}

func TestSessionIDAuth_EncodeVerifyReplayAndExpiry(t *testing.T) {
	psk := randomPSK(t)
	var cr [32]byte
	_, _ = rand.Read(cr[:])

	base := time.Unix(1700000000, 0)
	sid, err := EncodeSessionID(psk, cr[:], base)
	if err != nil {
		t.Fatalf("EncodeSessionID: %v", err)
	}
	if len(sid) != SessionIDLen {
		t.Fatalf("expected 32B SessionID, got %d", len(sid))
	}

	cache := NewReplayCache(128)

	// Valid within window.
	if !VerifySessionID(psk, cr[:], sid, base.Add(30*time.Second), 60*time.Second, cache) {
		t.Fatalf("expected valid SessionID to pass")
	}
	// Immediate replay must be rejected.
	if VerifySessionID(psk, cr[:], sid, base.Add(31*time.Second), 60*time.Second, cache) {
		t.Fatalf("expected replayed SessionID to be rejected")
	}

	// Wrong PSK must fail and NOT pollute replay cache.
	badPSK := randomPSK(t)
	sid2, err := EncodeSessionID(psk, cr[:], base)
	if err != nil {
		t.Fatal(err)
	}
	cacheBefore := cache.Len()
	if VerifySessionID(badPSK, cr[:], sid2, base, 60*time.Second, cache) {
		t.Fatalf("expected wrong PSK to fail")
	}
	if cache.Len() != cacheBefore {
		t.Fatalf("failed auth must not insert into replay cache")
	}

	// Expired (> +60s and < -60s) must fail.
	if VerifySessionID(psk, cr[:], sid2, base.Add(61*time.Second), 60*time.Second, cache) {
		t.Fatalf("expected +61s expired SessionID to fail")
	}
	if VerifySessionID(psk, cr[:], sid2, base.Add(-61*time.Second), 60*time.Second, cache) {
		t.Fatalf("expected -61s future SessionID to fail")
	}

	// Valid within window with different salt succeeds.
	if !VerifySessionID(psk, cr[:], sid2, base.Add(60*time.Second), 60*time.Second, cache) {
		t.Fatalf("expected boundary +60s SessionID to pass")
	}
}

func TestClientServerHandshake_AllFingerprintsExportIdenticalKeys(t *testing.T) {
	const sni = "stealth.example.test"
	_, _, cert, rootPool := generateTestCert(t, sni, 101)
	psk := randomPSK(t)
	cache := NewReplayCache(256)

	fingerprints := []string{"chrome", "firefox", "safari", "randomized"}

	for _, fp := range fingerprints {
		t.Run(fp, func(t *testing.T) {
			cConn, sConn := net.Pipe()
			defer cConn.Close()
			defer sConn.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			type serverRes struct {
				res ServerAcceptResult
				err error
			}
			sCh := make(chan serverRes, 1)
			go func() {
				res, err := ServerAccept(ctx, sConn, ServerOptions{
					PSK:          psk,
					ReplayWindow: 60 * time.Second,
					ReplayCache:  cache,
					GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
						return &cert, nil
					},
				})
				sCh <- serverRes{res: res, err: err}
			}()

			cKeys, err := ClientHandshake(ctx, cConn, ClientOptions{
				SNI:         sni,
				Fingerprint: fp,
				PSK:         psk,
				RootCAs:     rootPool, // Strict certificate chain verification (no InsecureSkipVerify)
			})
			if err != nil {
				t.Fatalf("ClientHandshake(%s): %v", fp, err)
			}

			sr := <-sCh
			if sr.err != nil {
				t.Fatalf("ServerAccept(%s): %v", fp, sr.err)
			}
			if !sr.res.Authenticated {
				t.Fatalf("expected Authenticated=true for %s", fp)
			}
			if cKeys.ClientToServer != sr.res.Keys.ClientToServer {
				t.Fatalf("ClientToServer key mismatch for %s", fp)
			}
			if cKeys.ServerToClient != sr.res.Keys.ServerToClient {
				t.Fatalf("ServerToClient key mismatch for %s", fp)
			}
			if cKeys.ClientToServer == [32]byte{} || cKeys.ServerToClient == [32]byte{} {
				t.Fatalf("exported zero AEAD key for %s", fp)
			}
			if cKeys.ClientToServer == cKeys.ServerToClient {
				t.Fatalf("expected distinct directional keys for %s", fp)
			}
		})
	}
}

func TestServerAccept_ReplayAttackAndExpiredTimestampTriggerFallback(t *testing.T) {
	const sni = "decoy.example.test"
	_, _, cert, rootPool := generateTestCert(t, sni, 202)
	psk := randomPSK(t)
	cache := NewReplayCache(256)

	// Start a mock decoy HTTPS server.
	decoy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "DECOY-HTTPS-OK")
	}))
	decoy.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	decoy.StartTLS()
	defer decoy.Close()
	decoyAddr := decoy.Listener.Addr().String()

	// 1. Capture raw ClientHello from a genuine authenticated handshake.
	var capturedClientHello bytes.Buffer
	{
		cConn, sConn := net.Pipe()
		recordingServerConn := &tapReadConn{Conn: sConn, buf: &capturedClientHello}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		sCh := make(chan ServerAcceptResult, 1)
		errCh := make(chan error, 1)
		go func() {
			res, err := ServerAccept(ctx, recordingServerConn, ServerOptions{
				PSK:          psk,
				ReplayWindow: 60 * time.Second,
				ReplayCache:  cache,
				GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return &cert, nil
				},
				FallbackAddr: decoyAddr,
			})
			sCh <- res
			errCh <- err
		}()

		_, err := ClientHandshake(ctx, cConn, ClientOptions{
			SNI:         sni,
			Fingerprint: "chrome",
			PSK:         psk,
			RootCAs:     rootPool,
		})
		cancel()
		_ = cConn.Close()
		_ = sConn.Close()
		if err != nil {
			t.Fatalf("initial valid handshake failed: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("initial server accept failed: %v", err)
		}
		if res := <-sCh; !res.Authenticated {
			t.Fatalf("expected initial handshake authenticated")
		}
	}

	// Extract just the first TLS ClientHello record from captured bytes.
	raw := capturedClientHello.Bytes()
	if len(raw) < 5 || raw[0] != tlsRecordTypeHandshake {
		t.Fatalf("failed to capture ClientHello record (len=%d)", len(raw))
	}
	chLen := 5 + (int(raw[3])<<8 | int(raw[4]))
	clientHelloRecord := append([]byte(nil), raw[:chLen]...)

	// 2. Replay the exact ClientHello -> must NOT authenticate; must fall back to decoy!
	{
		cConn, sConn := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		type sOut struct {
			res ServerAcceptResult
			err error
		}
		sCh := make(chan sOut, 1)
		go func() {
			res, err := ServerAccept(ctx, sConn, ServerOptions{
				PSK:          psk,
				ReplayWindow: 60 * time.Second,
				ReplayCache:  cache,
				GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return &cert, nil
				},
				FallbackAddr: decoyAddr,
			})
			sCh <- sOut{res, err}
		}()

		if _, err := cConn.Write(clientHelloRecord); err != nil {
			t.Fatalf("write replayed ClientHello: %v", err)
		}
		// Decoy server responds with ServerHello (0x16 0x03 ...).
		respHdr := make([]byte, 5)
		if _, err := io.ReadFull(cConn, respHdr); err != nil {
			t.Fatalf("expected decoy ServerHello response on replay, got err: %v", err)
		}
		if respHdr[0] != tlsRecordTypeHandshake {
			t.Fatalf("expected TLS Handshake record from decoy, got 0x%02x", respHdr[0])
		}
		_ = cConn.Close()

		out := <-sCh
		_ = sConn.Close()
		if out.err != nil {
			t.Fatalf("replay fallback returned error: %v", out.err)
		}
		if out.res.Authenticated {
			t.Fatalf("REPLAY ATTACK SUCCEEDED: expected Authenticated=false")
		}
	}

	// 3. Expired timestamp (> ±60s) must trigger fallback, NOT authenticate.
	{
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		type sOut struct {
			res ServerAcceptResult
			err error
		}
		sCh := make(chan sOut, 1)
		go func() {
			res, err := ServerAccept(ctx, sConn, ServerOptions{
				PSK:          psk,
				ReplayWindow: 60 * time.Second,
				ReplayCache:  cache,
				GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return &cert, nil
				},
				FallbackAddr: decoyAddr,
			})
			sCh <- sOut{res, err}
		}()

		// Client clock skewed by -120 seconds (beyond 60s window).
		// Note: uTLS will complete TLS with the decoy HTTPS server because decoy uses the same cert,
		// so ClientHandshake returns nil, then we close and verify ServerAccept saw Authenticated=false!
		_, err := ClientHandshake(ctx, cConn, ClientOptions{
			SNI:         sni,
			Fingerprint: "chrome",
			PSK:         psk,
			RootCAs:     rootPool,
			Now:         func() time.Time { return time.Now().Add(-120 * time.Second) },
		})
		if err != nil {
			t.Fatalf("expected expired client to seamlessly handshake with decoy TLS server, got: %v", err)
		}
		_ = cConn.Close()

		out := <-sCh
		if out.err != nil {
			t.Fatalf("expired fallback error: %v", out.err)
		}
		if out.res.Authenticated {
			t.Fatalf("EXPIRED TIMESTAMP ACCEPTED: expected Authenticated=false")
		}
	}
}

func TestServerAccept_ActiveProbersReceiveExactDecoyResponse(t *testing.T) {
	const sni = "probe.example.test"
	_, _, cert, rootPool := generateTestCert(t, sni, 303)
	psk := randomPSK(t)
	cache := NewReplayCache(128)

	// Subtest A: Standard crypto/tls.Client (HTTPS prober without PSK) -> httptest.NewTLSServer decoy.
	t.Run("HTTPS_Prober_To_Decoy", func(t *testing.T) {
		const decoyBody = "Welcome to Caddy Public Website 2026"
		decoy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Decoy", "real-caddy")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, decoyBody)
		}))
		decoy.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		decoy.StartTLS()
		defer decoy.Close()

		cConn, sConn := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		type sOut struct {
			res ServerAcceptResult
			err error
		}
		sCh := make(chan sOut, 1)
		go func() {
			defer sConn.Close()
			res, err := ServerAccept(ctx, sConn, ServerOptions{
				PSK:          psk,
				ReplayWindow: 60 * time.Second,
				ReplayCache:  cache,
				GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return &cert, nil
				},
				FallbackAddr: decoy.Listener.Addr().String(),
			})
			sCh <- sOut{res, err}
		}()

		proberTLS := tls.Client(cConn, &tls.Config{
			ServerName: sni,
			RootCAs:    rootPool,
		})
		if err := proberTLS.HandshakeContext(ctx); err != nil {
			t.Fatalf("prober TLS handshake failed: %v", err)
		}
		if _, err := io.WriteString(proberTLS, "GET / HTTP/1.1\r\nHost: "+sni+"\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatalf("prober write HTTP request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(proberTLS), nil)
		if err != nil {
			t.Fatalf("prober read HTTP response: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = proberTLS.Close()

		if resp.StatusCode != http.StatusOK || string(body) != decoyBody || resp.Header.Get("X-Decoy") != "real-caddy" {
			t.Fatalf("unexpected decoy response: status=%d header=%q body=%q", resp.StatusCode, resp.Header.Get("X-Decoy"), string(body))
		}

		out := <-sCh
		if out.err != nil {
			t.Fatalf("ServerAccept error on HTTPS prober: %v", out.err)
		}
		if out.res.Authenticated {
			t.Fatalf("prober must NOT be authenticated")
		}
	})

	// Subtest B: Raw plaintext HTTP garbage probe -> TCP echo decoy server.
	t.Run("RawHTTP_Garbage_To_Decoy", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		const decoyReply = "HTTP/1.1 400 Bad Request\r\nServer: decoy-tcp\r\nConnection: close\r\n\r\nPLAIN-DECOY"
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 512)
			n, _ := conn.Read(buf)
			if strings.HasPrefix(string(buf[:n]), "GET /probe") {
				_, _ = io.WriteString(conn, decoyReply)
			}
		}()

		cConn, sConn := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		type sOut struct {
			res ServerAcceptResult
			err error
		}
		sCh := make(chan sOut, 1)
		go func() {
			defer sConn.Close()
			res, err := ServerAccept(ctx, sConn, ServerOptions{
				PSK:          psk,
				ReplayWindow: 60 * time.Second,
				ReplayCache:  cache,
				GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return &cert, nil
				},
				FallbackAddr: ln.Addr().String(),
			})
			sCh <- sOut{res, err}
		}()

		if _, err := io.WriteString(cConn, "GET /probe HTTP/1.1\r\nHost: probe.example.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(cConn)
		_ = cConn.Close()
		if err != nil {
			t.Fatalf("read decoy reply: %v", err)
		}
		if string(got) != decoyReply {
			t.Fatalf("decoy reply mismatch:\ngot:  %q\nwant: %q", string(got), decoyReply)
		}

		out := <-sCh
		if out.err != nil || out.res.Authenticated {
			t.Fatalf("unexpected server result on raw HTTP probe: auth=%v err=%v", out.res.Authenticated, out.err)
		}
	})

	// Subtest C: Empty FallbackAddr -> benign TLS 404 Not Found.
	t.Run("NoFallbackAddr_Benign404", func(t *testing.T) {
		cConn, sConn := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		sCh := make(chan error, 1)
		go func() {
			defer sConn.Close()
			res, err := ServerAccept(ctx, sConn, ServerOptions{
				PSK:          psk,
				ReplayWindow: 60 * time.Second,
				ReplayCache:  cache,
				GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return &cert, nil
				},
				FallbackAddr: "",
			})
			if res.Authenticated {
				sCh <- fmt.Errorf("unexpected auth")
				return
			}
			sCh <- err
		}()

		proberTLS := tls.Client(cConn, &tls.Config{ServerName: sni, RootCAs: rootPool})
		if err := proberTLS.HandshakeContext(ctx); err != nil {
			t.Fatalf("prober handshake failed: %v", err)
		}
		_, _ = io.WriteString(proberTLS, "GET / HTTP/1.1\r\nHost: "+sni+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(proberTLS), nil)
		if err != nil {
			t.Fatalf("read 404 response: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		// Drain server close_notify alert cleanly on unbuffered net.Pipe.
		_, _ = io.Copy(io.Discard, proberTLS)
		_ = cConn.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 Not Found, got %d", resp.StatusCode)
		}
		if err := <-sCh; err != nil {
			t.Fatalf("ServerAccept error: %v", err)
		}
	})
}

func TestCertReloader_HotReloadOnDiskChange(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")

	cert1PEM, key1PEM, _, _ := generateTestCert(t, "reload.example.test", 1001)
	if err := os.WriteFile(certPath, cert1PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key1PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	reloader, err := NewCertReloader(certPath, keyPath, 0)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	c1, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf1, err := x509.ParseCertificate(c1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf1.SerialNumber.Int64() != 1001 {
		t.Fatalf("expected initial serial 1001, got %d", leaf1.SerialNumber.Int64())
	}

	// Simulate Caddy renewing the cert on disk.
	cert2PEM, key2PEM, _, _ := generateTestCert(t, "reload.example.test", 2002)
	if err := os.WriteFile(certPath, cert2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key2PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	c2, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf2, err := x509.ParseCertificate(c2.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf2.SerialNumber.Int64() != 2002 {
		t.Fatalf("expected hot-reloaded serial 2002, got %d", leaf2.SerialNumber.Int64())
	}
}

type tapReadConn struct {
	net.Conn
	buf *bytes.Buffer
}

func (c *tapReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.buf.Write(p[:n])
	}
	return n, err
}

func TestStatelessInit_AuthReplayAntiPollutionAndGRO(t *testing.T) {
	psk := randomPSK(t)
	wrongPSK := randomPSK(t)
	cache := NewReplayCache(128)
	now := time.Unix(1760000000, 0)

	// 1. Valid encode -> TLS 1.3 AppData header check + ephemeral X25519 keys.
	wire1, cPriv1, err := EncodeStatelessInit(psk, now)
	if err != nil {
		t.Fatalf("EncodeStatelessInit: %v", err)
	}
	if len(wire1) < StatelessHeaderLen+StatelessMinPadLen || len(wire1) > StatelessHeaderLen+StatelessMaxPadLen {
		t.Fatalf("unexpected stateless init len %d", len(wire1))
	}
	if wire1[0] != 0x17 || wire1[1] != 0x03 || wire1[2] != 0x03 {
		t.Fatalf("init missing 5-byte TLS 1.3 AppData header: got %x", wire1[:5])
	}
	if int(binary.BigEndian.Uint16(wire1[3:5])) != len(wire1)-StatelessTLSHeaderLen {
		t.Fatalf("init TLS AppData length mismatch: hdr=%d want=%d", binary.BigEndian.Uint16(wire1[3:5]), len(wire1)-StatelessTLSHeaderLen)
	}

	// Ensure distinct ephemeral X25519 keys across sessions (PFS).
	wire2, cPriv2, err := EncodeStatelessInit(psk, now)
	if err != nil {
		t.Fatalf("EncodeStatelessInit #2: %v", err)
	}
	if bytes.Equal(wire1[5:37], wire2[5:37]) || bytes.Equal(cPriv1.PublicKey().Bytes(), cPriv2.PublicKey().Bytes()) {
		t.Fatal("stateless init must generate fresh ephemeral X25519 keys per session")
	}

	// 2. Unauthenticated garbage / wrong PSK / tampered header or padding must fail WITHOUT polluting ReplayCache!
	for i := 0; i < 64; i++ {
		garbage := make([]byte, StatelessHeaderLen+32)
		_, _ = rand.Read(garbage)
		if _, _, ok := VerifyStatelessInit(psk, garbage, now, 60*time.Second, cache); ok {
			t.Fatalf("random garbage unexpectedly authenticated")
		}
	}
	if _, _, ok := VerifyStatelessInit(wrongPSK, wire1, now, 60*time.Second, cache); ok {
		t.Fatalf("wrong PSK unexpectedly authenticated")
	}
	tamperedPad := append([]byte(nil), wire1...)
	tamperedPad[len(tamperedPad)-1] ^= 0x01 // flip bit in padding
	if _, _, ok := VerifyStatelessInit(psk, tamperedPad, now, 60*time.Second, cache); ok {
		t.Fatalf("tampered padding unexpectedly authenticated")
	}
	tamperedHdr := append([]byte(nil), wire1...)
	tamperedHdr[0] = 0x16 // wrong TLS record type
	if _, _, ok := VerifyStatelessInit(psk, tamperedHdr, now, 60*time.Second, cache); ok {
		t.Fatalf("tampered TLS header unexpectedly authenticated")
	}
	if cache.Len() != 0 {
		t.Fatalf("unauthenticated probes polluted ReplayCache: len=%d want 0", cache.Len())
	}

	// 3. Valid verification with GRO-coalesced trailing Data Mode bytes.
	trailing := []byte{0x17, 0x03, 0x03, 0x00, 0x20, 0xaa, 0xbb, 0xcc}
	coalesced := append(append([]byte(nil), wire1...), trailing...)
	cPub1, consumed, ok := VerifyStatelessInit(psk, coalesced, now.Add(5*time.Second), 60*time.Second, cache)
	if !ok {
		t.Fatal("valid stateless init rejected")
	}
	if consumed != len(wire1) {
		t.Fatalf("consumed=%d want %d", consumed, len(wire1))
	}
	if !bytes.Equal(cPub1.Bytes(), cPriv1.PublicKey().Bytes()) {
		t.Fatal("server extracted C_pub does not match client ephemeral public key")
	}
	if cache.Len() != 1 {
		t.Fatalf("expected 1 replay cache entry, got %d", cache.Len())
	}

	// 4. Server generates TLS 1.3 AppData-wrapped HMAC-authenticated S_pub confirm & PFS keys.
	confirmWire, srvKeys, err := EncodeStatelessConfirm(psk, cPub1)
	if err != nil {
		t.Fatalf("EncodeStatelessConfirm: %v", err)
	}
	if confirmWire[0] != 0x17 || confirmWire[1] != 0x03 || confirmWire[2] != 0x03 {
		t.Fatalf("confirm missing 5-byte TLS 1.3 AppData header: got %x", confirmWire[:5])
	}
	if int(binary.BigEndian.Uint16(confirmWire[3:5])) != len(confirmWire)-StatelessTLSHeaderLen {
		t.Fatalf("confirm TLS AppData length mismatch: hdr=%d want=%d", binary.BigEndian.Uint16(confirmWire[3:5]), len(confirmWire)-StatelessTLSHeaderLen)
	}
	if srvKeys.ClientToServer == srvKeys.ServerToClient || srvKeys.ClientToServer == [32]byte{} {
		t.Fatal("PFS directional keys must be distinct and non-zero")
	}

	// 5. Client verifies confirm (with GRO-coalesced trailing bytes) and derives identical PFS keys.
	coalescedConfirm := append(append([]byte(nil), confirmWire...), trailing...)
	cliKeys, confirmConsumed, ok := VerifyStatelessConfirm(psk, cPriv1, coalescedConfirm)
	if !ok {
		t.Fatal("valid server confirm rejected")
	}
	if confirmConsumed != len(confirmWire) {
		t.Fatalf("confirmConsumed=%d want %d", confirmConsumed, len(confirmWire))
	}
	if cliKeys != srvKeys {
		t.Fatal("client PFS keys do not match server PFS keys")
	}

	// Cross-session binding: confirm bound to C_pub1 must fail verification with cPriv2 or wrong PSK or tampered S_pub.
	if _, _, ok := VerifyStatelessConfirm(psk, cPriv2, confirmWire); ok {
		t.Fatal("server confirm accepted by different client ephemeral key")
	}
	if _, _, ok := VerifyStatelessConfirm(wrongPSK, cPriv1, confirmWire); ok {
		t.Fatal("server confirm accepted with wrong PSK")
	}
	tamperedConfirm := append([]byte(nil), confirmWire...)
	tamperedConfirm[10] ^= 0x80 // flip bit in S_pub
	if _, _, ok := VerifyStatelessConfirm(psk, cPriv1, tamperedConfirm); ok {
		t.Fatal("tampered S_pub confirm unexpectedly verified")
	}

	// Independent confirm for same C_pub produces distinct ephemeral server key & distinct PFS session keys.
	_, srvKeysAlt, err := EncodeStatelessConfirm(psk, cPub1)
	if err != nil {
		t.Fatalf("EncodeStatelessConfirm #2: %v", err)
	}
	if srvKeysAlt == srvKeys {
		t.Fatal("independent ephemeral server X25519 keys must yield distinct PFS session keys")
	}

	// 6. Exact init replay must be rejected.
	if _, _, ok := VerifyStatelessInit(psk, wire1, now.Add(6*time.Second), 60*time.Second, cache); ok {
		t.Fatal("replayed stateless init was accepted")
	}

	// 7. Expired timestamp (> ±60s) must be rejected without polluting cache.
	if _, _, ok := VerifyStatelessInit(psk, wire2, now.Add(120*time.Second), 60*time.Second, cache); ok {
		t.Fatal("expired stateless init was accepted")
	}
	if cache.Len() != 1 {
		t.Fatalf("expired init should not pollute replay cache: len=%d want 1", cache.Len())
	}
}
