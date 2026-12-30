package tls13

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// ClientOptions configures the Iran-side uTLS 1.3 authenticated handshake.
type ClientOptions struct {
	SNI                string
	Fingerprint        string // "chrome", "firefox", "safari", or "randomized"
	Cipher             string // "auto" (default), "aes128gcm", or "chacha20poly1305"
	PSK                []byte // 32 bytes
	ALPN               []string
	RootCAs            *x509.CertPool
	InsecureSkipVerify bool // Strictly for unit tests; never enabled by default
	Now                func() time.Time
}

// ClientHandshake executes a genuine uTLS 1.3 handshake over conn, injecting
// the masked SessionID authentication token bound to uTLS's real ClientRandom,
// verifying the peer certificate chain, and exporting directional AEAD keys.
func ClientHandshake(ctx context.Context, conn net.Conn, opts ClientOptions) (SessionKeys, error) {
	if conn == nil {
		return SessionKeys{}, errors.New("tls13: nil client conn")
	}
	if strings.TrimSpace(opts.SNI) == "" {
		return SessionKeys{}, errors.New("tls13: SNI is required")
	}
	if len(opts.PSK) != PSKLen {
		return SessionKeys{}, ErrInvalidPSK
	}
	helloID, err := parseFingerprint(opts.Fingerprint)
	if err != nil {
		return SessionKeys{}, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	var (
		uConn *utls.UConn
		cfg   *utls.Config
	)

	newClient := func(id utls.ClientHelloID) (*utls.UConn, *utls.Config, error) {
		c := &utls.Config{
			ServerName:         opts.SNI,
			NextProtos:         alpn,
			RootCAs:            opts.RootCAs,
			InsecureSkipVerify: opts.InsecureSkipVerify,
			MinVersion:         utls.VersionTLS13,
			Renegotiation:      utls.RenegotiateNever,
		}
		uc := utls.UClient(conn, c, id)
		// CRITICAL ORDER: BuildHandshakeState populates uc.HandshakeState.Hello.Random first.
		if err := uc.BuildHandshakeState(); err != nil {
			return nil, nil, fmt.Errorf("tls13: utls BuildHandshakeState: %w", err)
		}
		return uc, c, nil
	}

	if helloID == utls.HelloRandomized {
		// HelloRandomized may occasionally generate a TLS 1.2-only ClientHello;
		// re-roll locally (zero network I/O) until TLS 1.3 is offered.
		const maxRolls = 32
		for i := 0; i < maxRolls; i++ {
			uc, c, err := newClient(utls.HelloRandomizedALPN)
			if err != nil {
				return SessionKeys{}, err
			}
			if offersTLS13(uc) {
				uConn, cfg = uc, c
				break
			}
		}
		if uConn == nil {
			uConn, cfg, err = newClient(utls.HelloChrome_Auto)
			if err != nil {
				return SessionKeys{}, err
			}
		}
	} else {
		uConn, cfg, err = newClient(helloID)
		if err != nil {
			return SessionKeys{}, err
		}
	}

	if uConn.HandshakeState.Hello == nil || len(uConn.HandshakeState.Hello.Random) != 32 {
		return SessionKeys{}, errors.New("tls13: utls did not populate 32-byte ClientRandom")
	}

	sid, err := EncodeSessionID(opts.PSK, uConn.HandshakeState.Hello.Random, nowFn())
	if err != nil {
		return SessionKeys{}, fmt.Errorf("tls13: encode SessionID: %w", err)
	}
	uConn.HandshakeState.Hello.SessionId = sid

	// Browser presets include RenegotiationInfoExtension (0xff01) on the wire for JA3/JA4
	// fidelity, which causes uTLS BuildHandshakeState to flip cfg.Renegotiation. TLS 1.3
	// forbids renegotiation, and uTLS disables ExportKeyingMaterial unless RenegotiateNever.
	// Resetting Renegotiation on both the extension and cfg preserves the exact wire
	// ClientHello bytes while enabling RFC 5705 ExportKeyingMaterial.
	for _, ext := range uConn.Extensions {
		if ri, ok := ext.(*utls.RenegotiationInfoExtension); ok {
			ri.Renegotiation = utls.RenegotiateNever
		}
	}
	cfg.Renegotiation = utls.RenegotiateNever

	// Re-marshal ClientHello with our authenticated SessionID before transmitting.
	if err := uConn.MarshalClientHello(); err != nil {
		return SessionKeys{}, fmt.Errorf("tls13: utls MarshalClientHello: %w", err)
	}

	if err := uConn.HandshakeContext(ctx); err != nil {
		return SessionKeys{}, fmt.Errorf("tls13: utls handshake failed: %w", err)
	}

	cfg.Renegotiation = utls.RenegotiateNever
	cs := uConn.ConnectionState()
	if cs.Version != utls.VersionTLS13 {
		return SessionKeys{}, fmt.Errorf("tls13: negotiated TLS version 0x%04x, require TLS 1.3", cs.Version)
	}

	exported, err := cs.ExportKeyingMaterial(ExporterLabel, opts.PSK, ExporterKeyBytes)
	if err != nil {
		return SessionKeys{}, fmt.Errorf("tls13: export keying material: %w", err)
	}
	keys, err := sessionKeysFromExported(exported)
	if err != nil {
		return SessionKeys{}, err
	}
	keys.Cipher = ResolveTLS13Cipher(opts.Cipher, cs.CipherSuite)
	return keys, nil
}

func offersTLS13(uc *utls.UConn) bool {
	if uc == nil || uc.HandshakeState.Hello == nil {
		return false
	}
	h := uc.HandshakeState.Hello
	hasV13 := false
	for _, v := range h.SupportedVersions {
		if v == utls.VersionTLS13 {
			hasV13 = true
			break
		}
	}
	if !hasV13 || len(h.KeyShares) == 0 {
		return false
	}
	// Ensure our top preferred curve (especially X25519MLKEM768) already has a matching
	// KeyShare so Go's crypto/tls server never wastes an extra RTT on HelloRetryRequest.
	if len(h.SupportedCurves) > 0 {
		topCurve := h.SupportedCurves[0]
		matched := false
		for _, ks := range h.KeyShares {
			if ks.Group == topCurve {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, cs := range h.CipherSuites {
		switch cs {
		case utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384, utls.TLS_CHACHA20_POLY1305_SHA256:
			return true
		}
	}
	return false
}

func parseFingerprint(fp string) (utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "", "chrome":
		return utls.HelloChrome_Auto, nil
	case "firefox":
		return utls.HelloFirefox_Auto, nil
	case "safari":
		return utls.HelloSafari_Auto, nil
	case "randomized":
		return utls.HelloRandomized, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("tls13: unsupported utls_fingerprint %q", fp)
	}
}
