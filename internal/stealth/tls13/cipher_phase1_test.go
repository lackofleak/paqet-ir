package tls13

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"paqet/internal/stealth/record"
)

func TestTLS13_CipherSelectionDeterministic(t *testing.T) {
	_, _, cert, pool := generateTestCert(t, "cipher-test.example.com", 42)
	psk := bytes.Repeat([]byte{0x77}, PSKLen)

	cases := []struct {
		name         string
		clientCipher string
		serverCipher string
		wantCipher   string // empty => assert equal between client and server
	}{
		{name: "explicit_aes128gcm", clientCipher: record.CipherAES128GCM, serverCipher: record.CipherAES128GCM, wantCipher: record.CipherAES128GCM},
		{name: "explicit_chacha20", clientCipher: record.CipherChaCha20Poly1305, serverCipher: record.CipherChaCha20Poly1305, wantCipher: record.CipherChaCha20Poly1305},
		{name: "auto_both", clientCipher: "auto", serverCipher: "auto", wantCipher: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cConn, sConn := net.Pipe()
			defer cConn.Close()
			defer sConn.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			srvCh := make(chan ServerAcceptResult, 1)
			srvErrCh := make(chan error, 1)
			go func() {
				res, err := ServerAccept(ctx, sConn, ServerOptions{
					PSK:            psk,
					Cipher:         tc.serverCipher,
					ReplayCache:    NewReplayCache(64),
					GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
				})
				srvErrCh <- err
				srvCh <- res
			}()

			cliKeys, err := ClientHandshake(ctx, cConn, ClientOptions{
				SNI:         "cipher-test.example.com",
				Fingerprint: "chrome",
				Cipher:      tc.clientCipher,
				PSK:         psk,
				RootCAs:     pool,
			})
			if err != nil {
				t.Fatalf("ClientHandshake: %v", err)
			}
			if srvErr := <-srvErrCh; srvErr != nil {
				t.Fatalf("ServerAccept: %v", srvErr)
			}
			srvRes := <-srvCh
			if !srvRes.Authenticated {
				t.Fatal("expected authenticated TLS 1.3 handshake")
			}
			if cliKeys.Cipher != srvRes.Keys.Cipher {
				t.Fatalf("cipher mismatch: client=%q server=%q", cliKeys.Cipher, srvRes.Keys.Cipher)
			}
			if tc.wantCipher != "" && cliKeys.Cipher != tc.wantCipher {
				t.Fatalf("got cipher %q, want %q", cliKeys.Cipher, tc.wantCipher)
			}
			if cliKeys.ClientToServer != srvRes.Keys.ClientToServer || cliKeys.ServerToClient != srvRes.Keys.ServerToClient {
				t.Fatal("exported keys mismatch")
			}
		})
	}
}

func TestStatelessPSK_CipherNegotiationAndHeterogeneousCPUs(t *testing.T) {
	psk := make([]byte, PSKLen)
	_, _ = rand.Read(psk)
	now := time.Now()

	// 1. Explicit AES-128-GCM and ChaCha20-Poly1305 end-to-end negotiation.
	pairs := []struct {
		name         string
		clientCipher string
		serverCipher string
		want         string
	}{
		{name: "both_aes128gcm", clientCipher: record.CipherAES128GCM, serverCipher: record.CipherAES128GCM, want: record.CipherAES128GCM},
		{name: "both_chacha20", clientCipher: record.CipherChaCha20Poly1305, serverCipher: record.CipherChaCha20Poly1305, want: record.CipherChaCha20Poly1305},
		{name: "client_auto_server_aes", clientCipher: "auto", serverCipher: record.CipherAES128GCM, want: record.CipherAES128GCM},
		{name: "client_aes_server_auto", clientCipher: record.CipherAES128GCM, serverCipher: "auto", want: record.CipherAES128GCM},
		{name: "client_auto_server_chacha", clientCipher: "auto", serverCipher: record.CipherChaCha20Poly1305, want: record.CipherChaCha20Poly1305},
		{name: "both_auto", clientCipher: "auto", serverCipher: "auto", want: ""},
	}

	for _, tc := range pairs {
		t.Run(tc.name, func(t *testing.T) {
			cache := NewReplayCache(64)
			initWire, cPriv, err := EncodeStatelessInitWithCipher(psk, now, tc.clientCipher)
			if err != nil {
				t.Fatalf("EncodeStatelessInitWithCipher: %v", err)
			}
			cPub, cPref, hasMeta, consumed, ok := VerifyStatelessInitWithCipher(psk, initWire, now, 60*time.Second, cache)
			if !ok || !hasMeta || consumed != len(initWire) {
				t.Fatalf("VerifyStatelessInitWithCipher failed: ok=%v hasMeta=%v consumed=%d", ok, hasMeta, consumed)
			}
			chosen := NegotiateStatelessCipher(tc.serverCipher, cPref, hasMeta)
			confirmWire, srvKeys, err := EncodeStatelessConfirmWithCipher(psk, cPub, chosen)
			if err != nil {
				t.Fatalf("EncodeStatelessConfirmWithCipher: %v", err)
			}
			cliKeys, confirmConsumed, ok := VerifyStatelessConfirm(psk, cPriv, confirmWire)
			if !ok || confirmConsumed != len(confirmWire) {
				t.Fatalf("VerifyStatelessConfirm failed: ok=%v consumed=%d", ok, confirmConsumed)
			}
			if cliKeys.Cipher != srvKeys.Cipher {
				t.Fatalf("stateless cipher mismatch: client=%q server=%q", cliKeys.Cipher, srvKeys.Cipher)
			}
			if tc.want != "" && cliKeys.Cipher != tc.want {
				t.Fatalf("got cipher %q, want %q", cliKeys.Cipher, tc.want)
			}
		})
	}

	// 2. Heterogeneous CPU simulation (e.g. x86_64 Iran with AES-NI + ARM64 Foreign without AES):
	//    When both are "auto" and either lacks hardware AES, server deterministically picks ChaCha20.
	if got := negotiateStatelessCipherWithHW("auto", StatelessCipherPrefAutoAES, true, false); got != record.CipherChaCha20Poly1305 {
		t.Fatalf("expected ChaCha20 when server lacks HW-AES, got %q", got)
	}
	if got := negotiateStatelessCipherWithHW("auto", StatelessCipherPrefAutoNoAES, true, true); got != record.CipherChaCha20Poly1305 {
		t.Fatalf("expected ChaCha20 when client lacks HW-AES, got %q", got)
	}
	if got := negotiateStatelessCipherWithHW("auto", StatelessCipherPrefAutoAES, true, true); got != record.CipherAES128GCM {
		t.Fatalf("expected AES-128-GCM when both have HW-AES, got %q", got)
	}
	// 3. Legacy v1.2 client (no cipher metadata) falls back to ChaCha20-Poly1305 cleanly.
	if got := negotiateStatelessCipherWithHW("auto", 0, false, true); got != record.CipherChaCha20Poly1305 {
		t.Fatalf("expected legacy v1.2 client fallback to ChaCha20, got %q", got)
	}
}
