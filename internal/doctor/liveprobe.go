//go:build linux

package doctor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
)

// DefaultLiveProber performs an active TLS 1.3 handshake connectivity probe.
//
// On the Iran role it connects to the configured Kharej peer on network.tunnel_port
// using TLS 1.3 with ServerName = stealth.sni, verifying peer reachability, TLS 1.3
// negotiation, certificate validity, and RTT.
//
// On the Kharej role it verifies local TLS 1.3 serving with stealth.cert_file/key_file
// over an ephemeral loopback listener (and checks TCP connect RTT to stealth.fallback_addr
// when configured), noting that full peer-to-peer RST-canary probing runs from Iran or
// via a stealth-wired LiveProber implementation.
type DefaultLiveProber struct {
	// RootCAs optionally overrides system root CAs for TLS verification (useful in tests).
	RootCAs *x509.CertPool
}

// NewDefaultLiveProber returns a DefaultLiveProber using the host system root CAs.
func NewDefaultLiveProber() *DefaultLiveProber {
	return &DefaultLiveProber{}
}

// Probe runs the default active live probe according to cfg.Role.
func (p *DefaultLiveProber) Probe(
	ctx context.Context,
	cfg *irconfig.Config,
	snap *netdisc.LinkSnapshot,
) (time.Duration, uint64, string, error) {
	if cfg == nil {
		return 0, 0, "", errors.New("doctor: config is nil")
	}
	if cfg.Role == irconfig.RoleKharej {
		return p.probeKharej(ctx, cfg)
	}
	return p.probeIran(ctx, cfg, snap)
}

func (p *DefaultLiveProber) probeIran(
	ctx context.Context,
	cfg *irconfig.Config,
	snap *netdisc.LinkSnapshot,
) (time.Duration, uint64, string, error) {
	if cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK {
		return 0, 0, "iran stateless_psk mode uses zero-SYN 0-RTT PSK authentication (plain TLS 1.3 probe skipped)", nil
	}

	targets := selectPeerTargets(cfg, snap)
	if len(targets) == 0 {
		return 0, 0, "", errors.New("no peer IP configured for active probe")
	}

	var errs []string
	for _, target := range targets {
		addr := net.JoinHostPort(target.ip, strconv.Itoa(int(cfg.Network.TunnelPort)))
		start := time.Now()
		dialer := &net.Dialer{}
		rawConn, err := dialer.DialContext(ctx, target.network, addr)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s (%s): %v", target.family, addr, err))
			continue
		}

		tlsCfg := &tls.Config{
			ServerName: cfg.Stealth.SNI,
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2", "http/1.1"},
			RootCAs:    p.RootCAs,
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		err = tlsConn.HandshakeContext(ctx)
		rtt := time.Since(start)
		cs := tlsConn.ConnectionState()
		_ = tlsConn.Close()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s (%s) TLS 1.3 handshake: %v", target.family, addr, err))
			continue
		}
		if cs.Version != tls.VersionTLS13 {
			errs = append(errs, fmt.Sprintf("%s (%s): negotiated non-TLS1.3 version 0x%x", target.family, addr, cs.Version))
			continue
		}

		detail := fmt.Sprintf("peer=%s family=%s tls=1.3 cipher=%s alpn=%q sni=%q",
			addr, target.family, tls.CipherSuiteName(cs.CipherSuite), cs.NegotiatedProtocol, cfg.Stealth.SNI)
		return rtt, 0, detail, nil
	}

	return 0, 0, "", fmt.Errorf("all peer TLS 1.3 probes failed: %s", strings.Join(errs, "; "))
}

func (p *DefaultLiveProber) probeKharej(ctx context.Context, cfg *irconfig.Config) (time.Duration, uint64, string, error) {
	if cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK &&
		strings.TrimSpace(cfg.Stealth.CertFile) == "" &&
		strings.TrimSpace(cfg.Stealth.KeyFile) == "" {
		return 0, 0, "kharej stateless_psk mode uses 0-RTT PSK authentication (no TLS certificate probe required)", nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.Stealth.CertFile, cfg.Stealth.KeyFile)
	if err != nil {
		return 0, 0, "", fmt.Errorf("load kharej cert/key: %w", err)
	}

	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return 0, 0, "", fmt.Errorf("parse kharej leaf cert: %w", err)
		}
	}

	pool := p.RootCAs
	if pool == nil {
		sysPool, poolErr := x509.SystemCertPool()
		if poolErr != nil || sysPool == nil {
			sysPool = x509.NewCertPool()
		}
		if leaf != nil && leaf.CheckSignatureFrom(leaf) == nil {
			sysPool.AddCert(leaf)
		}
		pool = sysPool
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, 0, "", fmt.Errorf("ephemeral loopback listener: %w", err)
	}
	defer ln.Close()

	srvErrCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			srvErrCh <- acceptErr
			return
		}
		defer conn.Close()
		srv := tls.Server(conn, &tls.Config{
			Certificates:           []tls.Certificate{cert},
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
			NextProtos:             []string{"h2", "http/1.1"},
		})
		srvErrCh <- srv.HandshakeContext(ctx)
	}()

	start := time.Now()
	dialer := &net.Dialer{}
	rawConn, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		return 0, 0, "", fmt.Errorf("loopback self-dial: %w", err)
	}
	cli := tls.Client(rawConn, &tls.Config{
		ServerName: cfg.Stealth.SNI,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		RootCAs:    pool,
	})
	cliErr := cli.HandshakeContext(ctx)
	rtt := time.Since(start)
	cs := cli.ConnectionState()
	_ = cli.Close()

	if cliErr != nil {
		return 0, 0, "", fmt.Errorf("kharej TLS 1.3 self-handshake failed: %w", cliErr)
	}
	select {
	case srvErr := <-srvErrCh:
		if srvErr != nil {
			return 0, 0, "", fmt.Errorf("kharej TLS 1.3 server side failed: %w", srvErr)
		}
	case <-ctx.Done():
		return 0, 0, "", ctx.Err()
	}

	var notes []string
	notes = append(notes, fmt.Sprintf("kharej TLS 1.3 self-handshake OK (cipher=%s sni=%q)", tls.CipherSuiteName(cs.CipherSuite), cfg.Stealth.SNI))

	if fb := strings.TrimSpace(cfg.Stealth.FallbackAddr); fb != "" {
		fbStart := time.Now()
		fbConn, fbErr := dialer.DialContext(ctx, "tcp", fb)
		if fbErr != nil {
			return 0, 0, "", fmt.Errorf("fallback_addr %q probe failed: %w", fb, fbErr)
		}
		_ = fbConn.Close()
		notes = append(notes, fmt.Sprintf("fallback_addr=%s TCP RTT=%s", fb, formatRTT(time.Since(fbStart))))
	}

	return rtt, 0, strings.Join(notes, "; "), nil
}

type peerTarget struct {
	family  string
	network string
	ip      string
}

func selectPeerTargets(cfg *irconfig.Config, snap *netdisc.LinkSnapshot) []peerTarget {
	mode := cfg.Network.Mode
	v4 := strings.TrimSpace(cfg.Network.PeerIPv4)
	v6 := strings.TrimSpace(cfg.Network.PeerIPv6)

	var out []peerTarget
	addV6 := func() {
		if v6 != "" && (snap == nil || snap.IPv6 != nil || mode == irconfig.ModeIPv6) {
			out = append(out, peerTarget{family: "ipv6", network: "tcp6", ip: v6})
		}
	}
	addV4 := func() {
		if v4 != "" && (snap == nil || snap.IPv4 != nil || mode == irconfig.ModeIPv4) {
			out = append(out, peerTarget{family: "ipv4", network: "tcp4", ip: v4})
		}
	}

	switch mode {
	case irconfig.ModeIPv4:
		addV4()
	case irconfig.ModeIPv6:
		addV6()
	default:
		if cfg.Network.PreferIPv6Enabled() {
			addV6()
			addV4()
		} else {
			addV4()
			addV6()
		}
	}
	return out
}
