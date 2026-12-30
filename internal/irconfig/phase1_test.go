package irconfig

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase1_ConfigOptionsDefaultsValidationAndRoundTrip(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate failed: %v", err)
		}
		if cfg.Stealth.EffectiveCipher() != CipherAuto {
			t.Fatalf("expected default cipher=auto, got %q", cfg.Stealth.EffectiveCipher())
		}
		if !cfg.Transport.PacingEnabledValue() {
			t.Fatal("expected pacing_enabled default true")
		}
		if cfg.Transport.EffectiveUDPMode() != UDPModeDatagram {
			t.Fatalf("expected default udp_mode=datagram, got %q", cfg.Transport.EffectiveUDPMode())
		}
		if !cfg.Transport.PLPMTUDEnabledValue() {
			t.Fatal("expected plpmtud_enabled default true on balanced profile")
		}
		if cfg.Transport.EffectiveEngine() != EngineV2 {
			t.Fatalf("expected default transport.engine=v2, got %q", cfg.Transport.EffectiveEngine())
		}
	})

	t.Run("rescue_disables_plpmtud_automatically", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.Transport.Profile = ProfileRescue
		cfg.Transport.PLPMTUDEnabled = BoolPtr(true)
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate failed: %v", err)
		}
		if cfg.Transport.PLPMTUDEnabledValue() {
			t.Fatal("expected PLPMTUD automatically disabled in rescue profile")
		}
	})

	t.Run("round_trip_yaml_phase1_fields", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "phase1.yaml")

		cfg := validBaseConfig(RoleIran)
		cfg.Stealth.Cipher = CipherAES128GCM
		cfg.Transport.PacingEnabled = BoolPtr(true)
		cfg.Transport.MaxRateMbps = 120.5
		cfg.Transport.MinSurvivalMbps = 4.0
		cfg.Transport.UDPMode = UDPModeStream
		cfg.Transport.Engine = EngineLegacyKCP
		cfg.Transport.PLPMTUDEnabled = BoolPtr(false)

		if err := cfg.Save(p); err != nil {
			t.Fatalf("Save: %v", err)
		}
		loaded, err := Load(p)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if loaded.Stealth.EffectiveCipher() != CipherAES128GCM {
			t.Fatalf("cipher round-trip mismatch: %q", loaded.Stealth.EffectiveCipher())
		}
		if loaded.Transport.MaxRateMbps != 120.5 || loaded.Transport.MinSurvivalMbps != 4.0 {
			t.Fatalf("pacing rates mismatch: max=%v min=%v", loaded.Transport.MaxRateMbps, loaded.Transport.MinSurvivalMbps)
		}
		if loaded.Transport.EffectiveUDPMode() != UDPModeStream {
			t.Fatalf("udp_mode mismatch: %q", loaded.Transport.EffectiveUDPMode())
		}
		if loaded.Transport.EffectiveEngine() != EngineLegacyKCP {
			t.Fatalf("engine mismatch: %q", loaded.Transport.EffectiveEngine())
		}
		if loaded.Transport.PLPMTUDEnabledValue() {
			t.Fatal("expected plpmtud_enabled=false to survive round-trip")
		}
	})

	t.Run("rejections", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(*Config)
			wantErr string
		}{
			{
				name:    "invalid cipher",
				mutate:  func(c *Config) { c.Stealth.Cipher = "aes256cbc" },
				wantErr: "stealth.cipher",
			},
			{
				name:    "invalid udp_mode",
				mutate:  func(c *Config) { c.Transport.UDPMode = "raw" },
				wantErr: "transport.udp_mode",
			},
			{
				name:    "invalid engine",
				mutate:  func(c *Config) { c.Transport.Engine = "quic" },
				wantErr: "transport.engine",
			},
			{
				name:    "negative max_rate_mbps",
				mutate:  func(c *Config) { c.Transport.MaxRateMbps = -10 },
				wantErr: "transport.max_rate_mbps",
			},
			{
				name: "min_survival exceeds max_rate",
				mutate: func(c *Config) {
					c.Transport.MaxRateMbps = 5
					c.Transport.MinSurvivalMbps = 10
				},
				wantErr: "transport.min_survival_mbps",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := validBaseConfig(RoleIran)
				cfg.ApplyDefaults()
				tc.mutate(cfg)
				err := cfg.Validate()
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
			})
		}
	})
}
