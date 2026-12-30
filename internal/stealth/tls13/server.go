package tls13

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	tlsRecordTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	maxPeekBytes           = 16384 + 256
	defaultCertCheckPeriod = time.Second
	defaultFallbackDialTO  = 5 * time.Second
)

// CertReloader loads a PEM certificate/key pair from disk and automatically reloads
// it whenever the underlying files change (e.g., Caddy Let's Encrypt renewals).
type CertReloader struct {
	certFile    string
	keyFile     string
	checkPeriod time.Duration

	mu        sync.RWMutex
	cert      *tls.Certificate
	certMtime time.Time
	certSize  int64
	keyMtime  time.Time
	keySize   int64
	lastCheck time.Time
}

// NewCertReloader loads the initial certificate pair immediately and returns a hot-reloading provider.
func NewCertReloader(certFile, keyFile string, checkPeriod time.Duration) (*CertReloader, error) {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return nil, errors.New("tls13: cert_file and key_file are required")
	}
	if checkPeriod < 0 {
		checkPeriod = 0
	}
	r := &CertReloader{
		certFile:    certFile,
		keyFile:     keyFile,
		checkPeriod: checkPeriod,
	}
	if err := r.reload(true); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate implements tls.Config.GetCertificate with transparent hot-reload.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now()

	r.mu.RLock()
	needCheck := r.checkPeriod == 0 || now.Sub(r.lastCheck) >= r.checkPeriod
	cur := r.cert
	r.mu.RUnlock()

	if needCheck {
		_ = r.reload(false) // Keep serving last valid cert if mid-write fails.
		r.mu.RLock()
		cur = r.cert
		r.mu.RUnlock()
	}
	if cur == nil {
		return nil, errors.New("tls13: no certificate loaded")
	}
	return cur, nil
}

func (r *CertReloader) reload(force bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if !force && r.checkPeriod > 0 && now.Sub(r.lastCheck) < r.checkPeriod {
		return nil
	}
	r.lastCheck = now

	cs, err := os.Stat(r.certFile)
	if err != nil {
		return fmt.Errorf("tls13: stat cert %q: %w", r.certFile, err)
	}
	ks, err := os.Stat(r.keyFile)
	if err != nil {
		return fmt.Errorf("tls13: stat key %q: %w", r.keyFile, err)
	}

	if !force && r.cert != nil &&
		cs.ModTime().Equal(r.certMtime) && cs.Size() == r.certSize &&
		ks.ModTime().Equal(r.keyMtime) && ks.Size() == r.keySize {
		return nil
	}

	pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("tls13: load keypair (%q, %q): %w", r.certFile, r.keyFile, err)
	}
	r.cert = &pair
	r.certMtime = cs.ModTime()
	r.certSize = cs.Size()
	r.keyMtime = ks.ModTime()
	r.keySize = ks.Size()
	return nil
}

// ServerOptions configures Kharej-side TLS 1.3 authentication and decoy fallback.
type ServerOptions struct {
	PSK             []byte
	Cipher          string // "auto" (default), "aes128gcm", or "chacha20poly1305"
	ReplayWindow    time.Duration
	ReplayCache     *ReplayCache
	GetCertificate  func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	CertReloader    *CertReloader
	ALPN            []string
	FallbackAddr    string
	FallbackTimeout time.Duration
	Now             func() time.Time
}

// ServerAcceptResult reports the outcome of ServerAccept.
// When Authenticated is false, the connection has already been transparently relayed
// to FallbackAddr (or served a benign 404/400) and should be closed.
type ServerAcceptResult struct {
	Authenticated bool
	Keys          SessionKeys
}

// ServerAccept inspects the incoming ClientHello before terminating TLS:
//   - Authenticated (valid PSK SessionID + timestamp + fresh salt): completes genuine
//     TLS 1.3 server handshake via crypto/tls.Server and exports directional AEAD keys.
//   - Unauthenticated / replay / expired / non-TLS garbage: transparently replays the
//     exact raw bytes to FallbackAddr (e.g., local Caddy) or serves a benign 404/400.
func ServerAccept(ctx context.Context, conn net.Conn, opts ServerOptions) (ServerAcceptResult, error) {
	if conn == nil {
		return ServerAcceptResult{}, errors.New("tls13: nil server conn")
	}
	if len(opts.PSK) != PSKLen {
		return ServerAcceptResult{}, ErrInvalidPSK
	}
	getCert := opts.GetCertificate
	if getCert == nil && opts.CertReloader != nil {
		getCert = opts.CertReloader.GetCertificate
	}
	if getCert == nil {
		return ServerAcceptResult{}, errors.New("tls13: GetCertificate or CertReloader is required")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	window := opts.ReplayWindow
	if window <= 0 {
		window = DefaultReplayWindow
	}
	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
	}

	rawPeek, clientRandom, sessionID, isTLS, err := peekClientHello(conn)
	if err != nil {
		return ServerAcceptResult{}, fmt.Errorf("tls13: peek client hello: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	replayConn := newPeekConn(conn, rawPeek)

	if isTLS && VerifySessionID(opts.PSK, clientRandom, sessionID, nowFn(), window, opts.ReplayCache) {
		tlsCfg := &tls.Config{
			GetCertificate:         getCert,
			MinVersion:             tls.VersionTLS13,
			NextProtos:             alpn,
			SessionTicketsDisabled: true, // Prevent unsolicited post-handshake records before Data Mode handoff.
		}
		tlsConn := tls.Server(replayConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return ServerAcceptResult{}, fmt.Errorf("tls13: server handshake failed: %w", err)
		}
		cs := tlsConn.ConnectionState()
		if cs.Version != tls.VersionTLS13 {
			return ServerAcceptResult{}, fmt.Errorf("tls13: negotiated TLS 0x%04x, require TLS 1.3", cs.Version)
		}
		exported, err := cs.ExportKeyingMaterial(ExporterLabel, opts.PSK, ExporterKeyBytes)
		if err != nil {
			return ServerAcceptResult{}, fmt.Errorf("tls13: server export keying material: %w", err)
		}
		keys, err := sessionKeysFromExported(exported)
		if err != nil {
			return ServerAcceptResult{}, err
		}
		keys.Cipher = ResolveTLS13Cipher(opts.Cipher, cs.CipherSuite)
		return ServerAcceptResult{Authenticated: true, Keys: keys}, nil
	}

	// Unauthenticated prober, replay, expired token, or non-TLS probe: transparent fallback.
	if err := handleFallback(ctx, replayConn, isTLS, getCert, alpn, opts.FallbackAddr, opts.FallbackTimeout); err != nil {
		return ServerAcceptResult{Authenticated: false}, err
	}
	return ServerAcceptResult{Authenticated: false}, nil
}

func handleFallback(
	ctx context.Context,
	clientConn net.Conn,
	isTLS bool,
	getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error),
	alpn []string,
	fallbackAddr string,
	fallbackTimeout time.Duration,
) error {
	if strings.TrimSpace(fallbackAddr) != "" {
		dialTO := fallbackTimeout
		if dialTO <= 0 {
			dialTO = defaultFallbackDialTO
		}
		dialer := net.Dialer{Timeout: dialTO}
		backend, err := dialer.DialContext(ctx, "tcp", fallbackAddr)
		if err != nil {
			return fmt.Errorf("tls13: dial fallback %q: %w", fallbackAddr, err)
		}
		defer backend.Close()
		relayBidirectional(ctx, clientConn, backend)
		return nil
	}

	// No fallback_addr configured: serve a benign TLS 404 (or HTTP 400 for non-TLS).
	if isTLS {
		tlsCfg := &tls.Config{
			GetCertificate: getCert,
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"http/1.1"},
		}
		tlsConn := tls.Server(clientConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil // Prober aborted or unsupported cipher; close cleanly.
		}
		// Read initial HTTP request (bounded short timeout) before replying 404.
		_ = tlsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		tmp := make([]byte, 2048)
		_, _ = tlsConn.Read(tmp)
		_ = tlsConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(tlsConn, "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nNot Found\n")
		_ = tlsConn.Close()
		return nil
	}

	_ = clientConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	return nil
}

func relayBidirectional(ctx context.Context, a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.SetDeadline(time.Now())
			_ = b.SetDeadline(time.Now())
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		}
	}

	go copyDir(b, a)
	go copyDir(a, b)
	wg.Wait()
}

// peekClientHello reads the initial bytes from conn and attempts to parse a TLS
// ClientHello header to extract ClientRandom (32B) and SessionID. All bytes read
// from conn are returned in raw so peekConn can replay them identically.
func peekClientHello(conn net.Conn) (raw []byte, clientRandom []byte, sessionID []byte, isTLS bool, err error) {
	var buf bytes.Buffer
	initial := make([]byte, 2048)

	// Read the first available chunk so non-TLS probes (e.g. raw HTTP) are preserved intact
	// in a single chunk when replayed to FallbackAddr.
	n, err := conn.Read(initial)
	if n > 0 {
		buf.Write(initial[:n])
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			if buf.Len() == 0 {
				return nil, nil, nil, false, io.EOF
			}
			// Proceed to inspect whatever bytes were read before EOF.
		} else {
			return buf.Bytes(), nil, nil, false, err
		}
	}

	// If fewer than 5 bytes arrived and it could still be a TLS Handshake record, top up to 5.
	if buf.Len() < 5 && (buf.Len() == 0 || buf.Bytes()[0] == tlsRecordTypeHandshake) {
		need := 5 - buf.Len()
		rest := make([]byte, need)
		m, rerr := io.ReadFull(conn, rest)
		if m > 0 {
			buf.Write(rest[:m])
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				return buf.Bytes(), nil, nil, false, nil
			}
			return buf.Bytes(), nil, nil, false, rerr
		}
	}

	b := buf.Bytes()
	if len(b) < 5 {
		return b, nil, nil, false, nil
	}

	// Check TLS Handshake record header: 0x16 0x03 0x00..0x03 <len>
	if b[0] != tlsRecordTypeHandshake || b[1] != 0x03 || b[2] > 0x03 {
		return b, nil, nil, false, nil
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen == 0 || recLen > maxPeekBytes {
		return b, nil, nil, false, nil
	}

	totalNeeded := 5 + recLen
	if buf.Len() < totalNeeded {
		rem := make([]byte, totalNeeded-buf.Len())
		m, rerr := io.ReadFull(conn, rem)
		if m > 0 {
			buf.Write(rem[:m])
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				return buf.Bytes(), nil, nil, true, nil
			}
			return buf.Bytes(), nil, nil, true, rerr
		}
	}

	b = buf.Bytes()
	body := b[5:totalNeeded]

	// Parse TLS Handshake message inside record payload:
	//   [0]     HandshakeType = 0x01 (ClientHello)
	//   [1..3]  uint24 length
	//   [4..5]  legacy_version (2B)
	//   [6..37] client_random (32B)
	//   [38]    legacy_session_id length (1B)
	//   [39..]  legacy_session_id
	if len(body) < 39 || body[0] != tlsHandshakeClientHello {
		return b, nil, nil, true, nil
	}
	sidLen := int(body[38])
	if 39+sidLen > len(body) {
		return b, nil, nil, true, nil
	}

	cr := make([]byte, 32)
	copy(cr, body[6:38])
	sid := make([]byte, sidLen)
	copy(sid, body[39:39+sidLen])
	return b, cr, sid, true, nil
}

// peekConn replays an already-read prefix before delegating to the underlying net.Conn.
type peekConn struct {
	net.Conn
	prefix []byte
}

func newPeekConn(conn net.Conn, prefix []byte) *peekConn {
	cp := make([]byte, len(prefix))
	copy(cp, prefix)
	return &peekConn{Conn: conn, prefix: cp}
}

func (p *peekConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		if len(p.prefix) == 0 {
			p.prefix = nil
		}
		return n, nil
	}
	return p.Conn.Read(b)
}
