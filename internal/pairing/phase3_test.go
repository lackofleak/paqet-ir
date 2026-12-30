package pairing

import (
	"bytes"
	"encoding/base64"
	"testing"

	"paqet/internal/irconfig"
)

func TestPairing_Phase3EngineAndMultipathModeCompat(t *testing.T) {
	psk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 32))

	cfg := &irconfig.Config{
		Role:     irconfig.RoleKharej,
		Instance: "edge-v25",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeDual,
			LocalIPv4:  "198.51.100.55",
			LocalIPv6:  "2001:db8:55::1",
			PeerIPv4:   "203.0.113.10",
			PeerIPv6:   "2001:db8:10::1",
			TunnelPort: 443,
			Multipath: irconfig.MultipathConfig{
				Enabled:       true,
				Mode:          irconfig.MultipathModeAuto,
				BondDualStack: true,
			},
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
			Engine:  irconfig.EngineV2,
			Profile: irconfig.ProfileBalanced,
		},
	}

	tok, err := FromKharejConfig(cfg, "198.51.100.55", "2001:db8:55::1")
	if err != nil {
		t.Fatalf("FromKharejConfig: %v", err)
	}
	if tok.EffectiveEngine() != irconfig.EngineV2 {
		t.Fatalf("expected engine=v2, got %q", tok.EffectiveEngine())
	}
	if tok.EffectiveMultipathMode() != irconfig.MultipathModeAuto {
		t.Fatalf("expected multipath_mode=auto, got %q", tok.EffectiveMultipathMode())
	}

	encoded, err := Encode(tok)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if decoded.EffectiveEngine() != irconfig.EngineV2 || decoded.EffectiveMultipathMode() != irconfig.MultipathModeAuto {
		t.Fatalf("decoded mismatch: engine=%q multipath=%q", decoded.EffectiveEngine(), decoded.EffectiveMultipathMode())
	}

	// Backward compatibility with v1.2/v1.3 tokens (omitting engine & multipath_mode).
	legacy := tok
	legacy.Engine = ""
	legacy.MultipathMode = ""
	legacyEnc, err := Encode(legacy)
	if err != nil {
		t.Fatalf("Encode legacy: %v", err)
	}
	legacyDec, err := Decode(legacyEnc)
	if err != nil {
		t.Fatalf("Decode legacy: %v", err)
	}
	if legacyDec.EffectiveEngine() != irconfig.EngineV2 {
		t.Fatalf("expected legacy default engine=v2, got %q", legacyDec.EffectiveEngine())
	}
	if legacyDec.EffectiveMultipathMode() != irconfig.MultipathModeOff {
		t.Fatalf("expected legacy default multipath_mode=off, got %q", legacyDec.EffectiveMultipathMode())
	}

	// Reject invalid engine or multipath_mode.
	badEng := tok
	badEng.Engine = "quic"
	if _, err := Encode(badEng); err == nil {
		t.Fatal("expected Encode to reject invalid engine")
	}
	badMP := tok
	badMP.MultipathMode = "turbo"
	if _, err := Encode(badMP); err == nil {
		t.Fatal("expected Encode to reject invalid multipath_mode")
	}
}
