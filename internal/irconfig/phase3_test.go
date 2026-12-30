package irconfig

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase3_MultipathAndStealthCamouflageConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate failed: %v", err)
		}
		if cfg.Network.Multipath.Enabled {
			t.Fatal("expected multipath.enabled default false")
		}
		if cfg.Network.Multipath.EffectiveMode() != MultipathModeOff {
			t.Fatalf("expected default multipath mode=off, got %q", cfg.Network.Multipath.EffectiveMode())
		}
		if cfg.Network.Multipath.EffectiveIPv6Stripes() != 1 {
			t.Fatalf("expected default ipv6_stripes=1, got %d", cfg.Network.Multipath.EffectiveIPv6Stripes())
		}
		if cfg.Stealth.EffectiveRecordCoalesce() != RecordCoalesceAuto {
			t.Fatalf("expected default record_coalesce=auto, got %q", cfg.Stealth.EffectiveRecordCoalesce())
		}
		if cfg.Stealth.EffectiveCoalesceMaxSegments() != DefaultCoalesceMaxSegments {
			t.Fatalf("expected default coalesce_max_segments=%d, got %d", DefaultCoalesceMaxSegments, cfg.Stealth.EffectiveCoalesceMaxSegments())
		}
		if cfg.Stealth.EffectiveControlPadMaxBytes() != DefaultControlPadMaxBytes {
			t.Fatalf("expected default control_pad_max_bytes=%d, got %d", DefaultControlPadMaxBytes, cfg.Stealth.EffectiveControlPadMaxBytes())
		}
	})

	t.Run("round_trip_yaml", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "phase3.yaml")
		cfg := validBaseConfig(RoleIran)
		cfg.Network.IPv6RotationCIDR = "2001:db8:cafe::/64"
		cfg.Network.Multipath = MultipathConfig{
			Enabled:       true,
			Mode:          MultipathModeStripe,
			IPv6Stripes:   3,
			BondDualStack: true,
		}
		cfg.Stealth.RecordCoalesce = RecordCoalesceAuto
		cfg.Stealth.CoalesceMaxSegments = 4
		cfg.Stealth.ControlPadMaxBytes = IntPtr(0)

		if err := cfg.Save(p); err != nil {
			t.Fatalf("Save: %v", err)
		}
		loaded, err := Load(p)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !loaded.Network.Multipath.Enabled || loaded.Network.Multipath.EffectiveMode() != MultipathModeStripe {
			t.Fatalf("multipath round-trip mismatch: %+v", loaded.Network.Multipath)
		}
		if loaded.Network.Multipath.EffectiveIPv6Stripes() != 3 || !loaded.Network.Multipath.BondDualStack {
			t.Fatalf("multipath stripes/bond mismatch: %+v", loaded.Network.Multipath)
		}
		if loaded.Stealth.EffectiveCoalesceMaxSegments() != 4 || loaded.Stealth.EffectiveControlPadMaxBytes() != 0 {
			t.Fatalf("stealth camouflage round-trip mismatch: maxSegs=%d ctrlPad=%d",
				loaded.Stealth.EffectiveCoalesceMaxSegments(), loaded.Stealth.EffectiveControlPadMaxBytes())
		}
	})

	t.Run("validation_rejections", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(*Config)
			wantErr string
		}{
			{
				name:    "invalid multipath mode",
				mutate:  func(c *Config) { c.Network.Multipath.Mode = "turbo" },
				wantErr: "network.multipath.mode",
			},
			{
				name:    "ipv6_stripes out of range",
				mutate:  func(c *Config) { c.Network.Multipath.IPv6Stripes = 5 },
				wantErr: "network.multipath.ipv6_stripes",
			},
			{
				name:    "invalid record_coalesce",
				mutate:  func(c *Config) { c.Stealth.RecordCoalesce = "always" },
				wantErr: "stealth.record_coalesce",
			},
			{
				name:    "coalesce_max_segments out of range",
				mutate:  func(c *Config) { c.Stealth.CoalesceMaxSegments = 6 },
				wantErr: "stealth.coalesce_max_segments",
			},
			{
				name:    "control_pad_max_bytes out of range",
				mutate:  func(c *Config) { c.Stealth.ControlPadMaxBytes = IntPtr(512) },
				wantErr: "stealth.control_pad_max_bytes",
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
