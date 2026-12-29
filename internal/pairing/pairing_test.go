package pairing

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"paqet/internal/irconfig"
)

func sampleValidToken() Token {
	psk := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	return Token{
		V:               CurrentVersion,
		Instance:        "edge-eu",
		Mode:            irconfig.ModeDual,
		PreferIPv6:      true,
		PeerIPv4:        "198.51.100.10",
		PeerIPv6:        "2001:db8:1::10",
		TunnelPort:      9443,
		SNI:             "cdn.example.net",
		PSK:             psk,
		Profile:         irconfig.ProfileBalanced,
		MTUIPv4:         irconfig.DefaultMTUIPv4,
		MTUIPv6:         irconfig.DefaultMTUIPv6,
		UTLSFingerprint: "chrome",
		ZeroChatter:     true,
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	want := sampleValidToken()

	encoded, err := Encode(want)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if !strings.HasPrefix(encoded, TokenPrefix) {
		t.Fatalf("encoded token missing prefix %q: %q", TokenPrefix, encoded)
	}
	// Ensure token body contains only pure base64url characters (no padding, no dots).
	body := strings.TrimPrefix(encoded, TokenPrefix)
	if strings.ContainsAny(body, "+/=. \r\n\t") {
		t.Fatalf("encoded token body is not pure raw base64url: %q", body)
	}

	got, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	if got != want {
		t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestEncodeDefaultsZeroVersion(t *testing.T) {
	tok := sampleValidToken()
	tok.V = 0

	encoded, err := Encode(tok)
	if err != nil {
		t.Fatalf("Encode with V=0 failed: %v", err)
	}
	got, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	if got.V != CurrentVersion {
		t.Fatalf("expected V=%d, got %d", CurrentVersion, got.V)
	}
}

func TestDecodeWhitespaceAndNewlineTrimming(t *testing.T) {
	want := sampleValidToken()
	encoded, err := Encode(want)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	// Simulate copy-paste with leading/trailing whitespace and wrapped lines.
	body := strings.TrimPrefix(encoded, TokenPrefix)
	wrapped := "  \n\t" + TokenPrefix + body[:24] + "\r\n" + body[24:60] + "  \n " + body[60:] + "\n\t  "

	got, err := Decode(wrapped)
	if err != nil {
		t.Fatalf("Decode with wrapped whitespace failed: %v", err)
	}
	if got != want {
		t.Fatalf("decoded token mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestDecodeDetectsCorruptionAndBitFlip(t *testing.T) {
	encoded, err := Encode(sampleValidToken())
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	body := strings.TrimPrefix(encoded, TokenPrefix)
	rawBytes, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}

	// 1. Flip a byte inside the JSON payload without updating the checksum.
	tamperedBytes := append([]byte(nil), rawBytes...)
	idx := strings.Index(string(tamperedBytes), "cdn.example.net")
	if idx < 0 {
		t.Fatalf("expected SNI in raw envelope")
	}
	tamperedBytes[idx] = 'x'
	tamperedToken := TokenPrefix + base64.RawURLEncoding.EncodeToString(tamperedBytes)
	if _, err := Decode(tamperedToken); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("expected sha256 mismatch error on payload tamper, got: %v", err)
	}

	// 2. Flip a character in the checksum itself.
	var env envelope
	if err := json.Unmarshal(rawBytes, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if env.SHA256[0] == 'a' {
		env.SHA256 = "b" + env.SHA256[1:]
	} else {
		env.SHA256 = "a" + env.SHA256[1:]
	}
	badEnv, _ := json.Marshal(env)
	badChecksumToken := TokenPrefix + base64.RawURLEncoding.EncodeToString(badEnv)
	if _, err := Decode(badChecksumToken); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("expected sha256 mismatch error on checksum bit-flip, got: %v", err)
	}

	// 3. Flip a character directly in the base64url string.
	mutBody := []byte(body)
	mid := len(mutBody) / 2
	if mutBody[mid] == 'A' {
		mutBody[mid] = 'B'
	} else {
		mutBody[mid] = 'A'
	}
	if _, err := Decode(TokenPrefix + string(mutBody)); err == nil {
		t.Fatal("expected error on mutated base64url token")
	}

	// 4. Truncated token.
	if _, err := Decode(encoded[:len(encoded)-5]); err == nil {
		t.Fatal("expected error on truncated token")
	}
}

func TestDecodeRejectsWrongVersion(t *testing.T) {
	for _, badV := range []int{0, 2, -1, 99} {
		tok := sampleValidToken()
		tok.V = badV
		payload, _ := json.Marshal(tok)
		sum := sha256.Sum256(payload)
		env := envelope{
			Payload: payload,
			SHA256:  hex.EncodeToString(sum[:]),
		}
		envBytes, _ := json.Marshal(env)
		raw := TokenPrefix + base64.RawURLEncoding.EncodeToString(envBytes)

		if _, err := Decode(raw); err == nil || !strings.Contains(err.Error(), "version") {
			t.Errorf("version=%d: expected version error, got: %v", badV, err)
		}
	}
}

func TestValidationRejectsMissingOrInvalidFields(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Token)
		wantErr string
	}{
		{
			name:    "bad version on Encode",
			mutate:  func(tok *Token) { tok.V = 2 },
			wantErr: "version",
		},
		{
			name:    "empty instance",
			mutate:  func(tok *Token) { tok.Instance = "" },
			wantErr: "instance",
		},
		{
			name:    "invalid instance chars",
			mutate:  func(tok *Token) { tok.Instance = "Bad Space!" },
			wantErr: "instance",
		},
		{
			name:    "invalid mode",
			mutate:  func(tok *Token) { tok.Mode = "hybrid" },
			wantErr: "mode",
		},
		{
			name:    "dual mode missing peer_ipv4",
			mutate:  func(tok *Token) { tok.PeerIPv4 = "" },
			wantErr: "peer_ipv4",
		},
		{
			name:    "dual mode missing peer_ipv6",
			mutate:  func(tok *Token) { tok.PeerIPv6 = "" },
			wantErr: "peer_ipv6",
		},
		{
			name:    "ipv4 mode missing peer_ipv4",
			mutate:  func(tok *Token) { tok.Mode = irconfig.ModeIPv4; tok.PeerIPv4 = "" },
			wantErr: "peer_ipv4",
		},
		{
			name:    "ipv6 mode missing peer_ipv6",
			mutate:  func(tok *Token) { tok.Mode = irconfig.ModeIPv6; tok.PeerIPv6 = "" },
			wantErr: "peer_ipv6",
		},
		{
			name:    "invalid ipv4 address",
			mutate:  func(tok *Token) { tok.PeerIPv4 = "2001:db8::1" },
			wantErr: "peer_ipv4",
		},
		{
			name:    "invalid ipv6 address",
			mutate:  func(tok *Token) { tok.PeerIPv6 = "198.51.100.1" },
			wantErr: "peer_ipv6",
		},
		{
			name:    "zero tunnel port",
			mutate:  func(tok *Token) { tok.TunnelPort = 0 },
			wantErr: "tunnel_port",
		},
		{
			name:    "empty sni",
			mutate:  func(tok *Token) { tok.SNI = "" },
			wantErr: "sni",
		},
		{
			name:    "ip as sni",
			mutate:  func(tok *Token) { tok.SNI = "198.51.100.1" },
			wantErr: "sni",
		},
		{
			name:    "short psk",
			mutate:  func(tok *Token) { tok.PSK = base64.StdEncoding.EncodeToString([]byte("short")) },
			wantErr: "psk",
		},
		{
			name:    "bad profile",
			mutate:  func(tok *Token) { tok.Profile = "turbo" },
			wantErr: "profile",
		},
		{
			name:    "mtu_ipv4 out of range",
			mutate:  func(tok *Token) { tok.MTUIPv4 = 2000 },
			wantErr: "mtu_ipv4",
		},
		{
			name:    "mtu_ipv6 out of range",
			mutate:  func(tok *Token) { tok.MTUIPv6 = 900 },
			wantErr: "mtu_ipv6",
		},
		{
			name:    "bad utls fingerprint",
			mutate:  func(tok *Token) { tok.UTLSFingerprint = "ie6" },
			wantErr: "utls_fingerprint",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := sampleValidToken()
			tc.mutate(&tok)
			_, err := Encode(tok)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestDecodeRejectsBadPrefixesAndGarbage(t *testing.T) {
	badInputs := []string{
		"",
		"   \n  ",
		"https://example.com",
		TokenPrefix,
		TokenPrefix + "   ",
		TokenPrefix + "!!!not-base64!!!",
		TokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"unknown":1}`)),
	}
	for _, in := range badInputs {
		if _, err := Decode(in); err == nil {
			t.Errorf("Decode(%q) succeeded, expected error", in)
		}
	}
}

func TestFromKharejConfig(t *testing.T) {
	psk := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	cfg := &irconfig.Config{
		Role:     irconfig.RoleKharej,
		Instance: "edge-relay",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeDual,
			PreferIPv6: irconfig.BoolPtr(true),
			PeerIPv4:   "198.51.100.2",
			PeerIPv6:   "2001:db8:2::2",
			TunnelPort: 9443,
			MTUIPv4:    1300,
			MTUIPv6:    1200,
		},
		Stealth: irconfig.StealthConfig{
			SNI:             "edge.example.org",
			UTLSFingerprint: "firefox",
			PSK:             psk,
			CertFile:        "/etc/ssl/cert.pem",
			KeyFile:         "/etc/ssl/key.pem",
			Idle: irconfig.IdleConfig{
				ZeroChatter: irconfig.BoolPtr(false),
			},
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileThroughput,
		},
	}

	tok, err := FromKharejConfig(cfg, "203.0.113.50", "2001:db8:50::1")
	if err != nil {
		t.Fatalf("FromKharejConfig failed: %v", err)
	}
	if tok.V != CurrentVersion ||
		tok.Instance != "edge-relay" ||
		tok.Mode != irconfig.ModeDual ||
		!tok.PreferIPv6 ||
		tok.PeerIPv4 != "203.0.113.50" ||
		tok.PeerIPv6 != "2001:db8:50::1" ||
		tok.TunnelPort != 9443 ||
		tok.SNI != "edge.example.org" ||
		tok.PSK != psk ||
		tok.Profile != irconfig.ProfileThroughput ||
		tok.MTUIPv4 != 1300 ||
		tok.MTUIPv6 != 1200 ||
		tok.UTLSFingerprint != "firefox" ||
		tok.ZeroChatter != false {
		t.Fatalf("unexpected token fields: %+v", tok)
	}

	// IPv4-only mode should omit PeerIPv6 even if a localV6 was passed.
	cfgV4 := *cfg
	cfgV4.Network.Mode = irconfig.ModeIPv4
	tokV4, err := FromKharejConfig(&cfgV4, "203.0.113.50", "2001:db8:50::1")
	if err != nil {
		t.Fatalf("FromKharejConfig(ipv4) failed: %v", err)
	}
	if tokV4.PeerIPv6 != "" || tokV4.PeerIPv4 != "203.0.113.50" {
		t.Fatalf("expected IPv4-only peer fields, got v4=%q v6=%q", tokV4.PeerIPv4, tokV4.PeerIPv6)
	}

	// Non-Kharej role must fail.
	cfgIran := *cfg
	cfgIran.Role = irconfig.RoleIran
	if _, err := FromKharejConfig(&cfgIran, "203.0.113.50", "2001:db8:50::1"); err == nil {
		t.Fatal("expected error for iran role")
	}
}

func TestPairingTokenStealthModeAndBackwardCompat(t *testing.T) {
	for _, sm := range []string{irconfig.StealthModeTLS13Real, irconfig.StealthModeStatelessPSK, irconfig.StealthModeAuto} {
		tok := sampleValidToken()
		tok.StealthMode = sm
		enc, err := Encode(tok)
		if err != nil {
			t.Fatalf("Encode(%s) failed: %v", sm, err)
		}
		dec, err := Decode(enc)
		if err != nil {
			t.Fatalf("Decode(%s) failed: %v", sm, err)
		}
		if dec.StealthMode != sm || dec.EffectiveStealthMode() != sm {
			t.Fatalf("stealth_mode mismatch for %s: got %q (effective %q)", sm, dec.StealthMode, dec.EffectiveStealthMode())
		}
	}

	// Legacy v1.0.x token without stealth_mode field must decode cleanly and default to tls13_real.
	legacy := sampleValidToken()
	legacy.StealthMode = ""
	enc, err := Encode(legacy)
	if err != nil {
		t.Fatalf("Encode legacy failed: %v", err)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatalf("Decode legacy failed: %v", err)
	}
	if dec.EffectiveStealthMode() != irconfig.StealthModeTLS13Real {
		t.Fatalf("expected legacy token EffectiveStealthMode=%q, got %q", irconfig.StealthModeTLS13Real, dec.EffectiveStealthMode())
	}

	// Invalid stealth_mode must be rejected.
	bad := sampleValidToken()
	bad.StealthMode = "invalid_mode"
	if _, err := Encode(bad); err == nil || !strings.Contains(err.Error(), "stealth_mode") {
		t.Fatalf("expected stealth_mode error, got: %v", err)
	}
}
