package pairing

import (
	"bytes"
	"encoding/base64"
	"testing"

	"paqet/internal/irconfig"
)

func TestPairing_CipherRoundTripAndV12BackwardCompat(t *testing.T) {
	psk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32))

	// 1. v1.3 token with explicit aes128gcm cipher round-trips cleanly.
	cfg := &irconfig.Config{
		Role:     irconfig.RoleKharej,
		Instance: "edge-v13",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeIPv4,
			LocalIPv4:  "198.51.100.55",
			PeerIPv4:   "203.0.113.10",
			TunnelPort: 443,
		},
		Stealth: irconfig.StealthConfig{
			Mode:     irconfig.StealthModeAuto,
			Cipher:   irconfig.CipherAES128GCM,
			SNI:      "edge.example.com",
			PSK:      psk,
			CertFile: "/tmp/cert.pem",
			KeyFile:  "/tmp/key.pem",
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileBalanced,
		},
	}

	tok, err := FromKharejConfig(cfg, "198.51.100.55", "")
	if err != nil {
		t.Fatalf("FromKharejConfig: %v", err)
	}
	if tok.EffectiveCipher() != irconfig.CipherAES128GCM {
		t.Fatalf("expected cipher aes128gcm, got %q", tok.EffectiveCipher())
	}

	encoded, err := Encode(tok)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if decoded.EffectiveCipher() != irconfig.CipherAES128GCM {
		t.Fatalf("decoded cipher mismatch: got %q", decoded.EffectiveCipher())
	}

	// 2. v1.2 legacy token (empty Cipher field) decodes cleanly and defaults EffectiveCipher() to "auto".
	legacy := tok
	legacy.Cipher = ""
	legacyEnc, err := Encode(legacy)
	if err != nil {
		t.Fatalf("Encode legacy: %v", err)
	}
	legacyDec, err := Decode(legacyEnc)
	if err != nil {
		t.Fatalf("Decode legacy: %v", err)
	}
	if legacyDec.EffectiveCipher() != irconfig.CipherAuto {
		t.Fatalf("expected legacy token EffectiveCipher()=auto, got %q", legacyDec.EffectiveCipher())
	}

	// 3. Invalid cipher is rejected.
	bad := tok
	bad.Cipher = "des"
	if _, err := Encode(bad); err == nil {
		t.Fatal("expected Encode to reject invalid cipher")
	}
}
