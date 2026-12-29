package irconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validBaseConfig(role string) *Config {
	pskBytes := bytes.Repeat([]byte{0x42}, 32)
	cfg := &Config{
		Role:     role,
		Instance: "edge-eu",
		Network: NetworkConfig{
			Mode:       ModeDual,
			PeerIPv4:   "198.51.100.10",
			PeerIPv6:   "2001:db8:100::10",
			TunnelPort: 2053,
		},
		Stealth: StealthConfig{
			SNI: "tunnel.example.com",
			PSK: base64.StdEncoding.EncodeToString(pskBytes),
		},
		Forwards: []ForwardConfig{
			{
				Name:   "xray-main",
				Listen: "127.0.0.1:18001",
				Target: "127.0.0.1:28001",
			},
		},
		Status: StatusConfig{
			Enabled: true,
			Listen:  "127.0.0.1:19101",
		},
	}
	if role == RoleKharej {
		cfg.Stealth.CertFile = "/etc/ssl/example/fullchain.pem"
		cfg.Stealth.KeyFile = "/etc/ssl/example/privkey.pem"
		cfg.Stealth.FallbackAddr = "127.0.0.1:8443"
	}
	return cfg
}

func TestConfigValidModesAndDefaults(t *testing.T) {
	t.Run("dual-stack kharej defaults", func(t *testing.T) {
		cfg := validBaseConfig(RoleKharej)
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid dual-stack kharej config, got: %v", err)
		}
		if cfg.Network.Interface != AutoValue {
			t.Errorf("expected interface=auto, got %q", cfg.Network.Interface)
		}
		if !cfg.Network.PreferIPv6Enabled() {
			t.Error("expected prefer_ipv6 default true")
		}
		if cfg.Network.MTUIPv4 != DefaultMTUIPv4 || cfg.Network.MTUIPv6 != DefaultMTUIPv6 {
			t.Errorf("unexpected default MTUs: v4=%d v6=%d", cfg.Network.MTUIPv4, cfg.Network.MTUIPv6)
		}
		if cfg.Stealth.Mode != StealthModeTLS13Real {
			t.Errorf("expected stealth.mode=%s, got %q", StealthModeTLS13Real, cfg.Stealth.Mode)
		}
		if cfg.Stealth.ReplayWindowSec != DefaultReplayWindowSec {
			t.Errorf("expected replay_window_sec=%d, got %d", DefaultReplayWindowSec, cfg.Stealth.ReplayWindowSec)
		}
		if cfg.Stealth.InitialPadPacketsCount() != DefaultInitialPadPkts {
			t.Errorf("expected initial_pad_packets=%d, got %d", DefaultInitialPadPkts, cfg.Stealth.InitialPadPacketsCount())
		}
		if !cfg.Stealth.Idle.ZeroChatterEnabled() {
			t.Error("expected zero_chatter default true")
		}
		if !cfg.Stealth.RSTCanaryEnabled() {
			t.Error("expected rst_canary default true")
		}
		if cfg.Pool.Sessions != DefaultPoolSessions {
			t.Errorf("expected pool.sessions=%d, got %d", DefaultPoolSessions, cfg.Pool.Sessions)
		}
		if cfg.Transport.Profile != ProfileBalanced {
			t.Errorf("expected transport.profile=%s, got %q", ProfileBalanced, cfg.Transport.Profile)
		}
	})

	t.Run("ipv4-only iran with hex PSK", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.Network.Mode = ModeIPv4
		cfg.Network.PeerIPv6 = ""
		cfg.Stealth.PSK = hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
		cfg.Status = StatusConfig{Enabled: true, Listen: "[::1]:19102"}
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid ipv4-only iran config, got: %v", err)
		}
		rawPSK, err := cfg.Stealth.DecodePSK()
		if err != nil || len(rawPSK) != 32 {
			t.Fatalf("expected 32-byte decoded hex PSK, got len=%d err=%v", len(rawPSK), err)
		}
	})

	t.Run("ipv6-only iran with /64 rotation", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.Network.Mode = ModeIPv6
		cfg.Network.PeerIPv4 = ""
		cfg.Network.IPv6RotationCIDR = "2001:db8:100::/64"
		cfg.Status.Enabled = false
		cfg.Status.Listen = ""
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid ipv6-only iran config, got: %v", err)
		}
	})
}

func TestExampleYAMLFilesLoadCleanly(t *testing.T) {
	files := []string{
		filepath.Join("..", "..", "configs", "kharej.example.yaml"),
		filepath.Join("..", "..", "configs", "iran.example.yaml"),
	}
	for _, f := range files {
		cfg, err := Load(f)
		if err != nil {
			t.Fatalf("example config %s failed to load: %v", f, err)
		}
		if warns := cfg.Warnings(); len(warns) != 0 {
			t.Errorf("example config %s emitted unexpected warnings: %v", f, warns)
		}
	}
}

func TestSaveAndLoadRoundTripPreservesExplicitFalsesAndDurations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "iran.yaml")

	cfg := validBaseConfig(RoleIran)
	cfg.Network.PreferIPv6 = BoolPtr(false)
	cfg.Stealth.InitialPadPackets = IntPtr(0)
	cfg.Stealth.Idle.ZeroChatter = BoolPtr(false)
	cfg.Stealth.RSTCanary = BoolPtr(false)
	cfg.Pool.RotateMinDuration = D(12 * time.Minute)
	cfg.Pool.RotateMaxDuration = D(30 * time.Minute)
	cfg.Pool.RotateMaxBytes = 64 * 1024 * 1024

	if err := cfg.Save(path); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("expected 0600 file permissions for config containing PSK, got %o", perm)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.Network.PreferIPv6Enabled() {
		t.Error("expected prefer_ipv6=false to survive round-trip")
	}
	if loaded.Stealth.InitialPadPacketsCount() != 0 {
		t.Errorf("expected initial_pad_packets=0 to survive round-trip, got %d", loaded.Stealth.InitialPadPacketsCount())
	}
	if loaded.Stealth.Idle.ZeroChatterEnabled() {
		t.Error("expected zero_chatter=false to survive round-trip")
	}
	if loaded.Stealth.RSTCanaryEnabled() {
		t.Error("expected rst_canary=false to survive round-trip")
	}
	if loaded.Pool.RotateMinDuration.Duration != 12*time.Minute {
		t.Errorf("expected rotate_min_duration=12m, got %s", loaded.Pool.RotateMinDuration.Duration)
	}
}

func TestConfigValidationRejections(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{
			name:    "reject public status.listen IPv4",
			mutate:  func(c *Config) { c.Status = StatusConfig{Enabled: true, Listen: "203.0.113.5:19101"} },
			wantErr: "must be a loopback IP",
		},
		{
			name:    "reject wildcard status.listen 0.0.0.0",
			mutate:  func(c *Config) { c.Status = StatusConfig{Enabled: true, Listen: "0.0.0.0:19101"} },
			wantErr: "must be a loopback IP",
		},
		{
			name:    "reject wildcard status.listen IPv6 ::",
			mutate:  func(c *Config) { c.Status = StatusConfig{Enabled: true, Listen: "[::]:19101"} },
			wantErr: "must be a loopback IP",
		},
		{
			name:    "reject hostname status.listen localhost",
			mutate:  func(c *Config) { c.Status = StatusConfig{Enabled: true, Listen: "localhost:19101"} },
			wantErr: "literal loopback IP",
		},
		{
			name:    "reject missing status.listen when enabled",
			mutate:  func(c *Config) { c.Status = StatusConfig{Enabled: true, Listen: ""} },
			wantErr: "status.listen is required",
		},
		{
			name:    "reject mtu_ipv4 below 576",
			mutate:  func(c *Config) { c.Network.MTUIPv4 = 500 },
			wantErr: "network.mtu_ipv4",
		},
		{
			name:    "reject mtu_ipv4 above 1460",
			mutate:  func(c *Config) { c.Network.MTUIPv4 = 1500 },
			wantErr: "network.mtu_ipv4",
		},
		{
			name:    "reject mtu_ipv6 below 1120",
			mutate:  func(c *Config) { c.Network.MTUIPv6 = 1100 },
			wantErr: "network.mtu_ipv6",
		},
		{
			name:    "reject mtu_ipv6 above 1420",
			mutate:  func(c *Config) { c.Network.MTUIPv6 = 1450 },
			wantErr: "network.mtu_ipv6",
		},
		{
			name:    "reject missing kharej cert_file",
			mutate:  func(c *Config) { c.Stealth.CertFile = "" },
			wantErr: "stealth.cert_file is required",
		},
		{
			name:    "reject missing kharej key_file",
			mutate:  func(c *Config) { c.Stealth.KeyFile = "" },
			wantErr: "stealth.key_file is required",
		},
		{
			name:    "reject missing tunnel_port",
			mutate:  func(c *Config) { c.Network.TunnelPort = 0 },
			wantErr: "network.tunnel_port is required",
		},
		{
			name:    "reject invalid instance slug uppercase",
			mutate:  func(c *Config) { c.Instance = "DE-01" },
			wantErr: "instance",
		},
		{
			name:    "reject dual mode missing peer_ipv6",
			mutate:  func(c *Config) { c.Network.Mode = ModeDual; c.Network.PeerIPv6 = "" },
			wantErr: "both network.peer_ipv4 and network.peer_ipv6",
		},
		{
			name:    "reject ipv6_rotation_cidr broader than /64",
			mutate:  func(c *Config) { c.Network.IPv6RotationCIDR = "2001:db8:100::/48" },
			wantErr: "must be /64 or smaller",
		},
		{
			name:    "reject short PSK",
			mutate:  func(c *Config) { c.Stealth.PSK = base64.StdEncoding.EncodeToString([]byte("too-short")) },
			wantErr: "stealth.psk",
		},
		{
			name:    "reject IP literal as SNI",
			mutate:  func(c *Config) { c.Stealth.SNI = "203.0.113.20" },
			wantErr: "must be a domain name",
		},
		{
			name:    "reject pool sessions out of range",
			mutate:  func(c *Config) { c.Pool.Sessions = 12 },
			wantErr: "pool.sessions",
		},
		{
			name: "reject forward wildcard listen",
			mutate: func(c *Config) {
				c.Forwards = []ForwardConfig{{Name: "bad", Listen: "0.0.0.0:18001", Target: "127.0.0.1:28001"}}
			},
			wantErr: "must not be a wildcard",
		},
		{
			name: "reject forward public target IP",
			mutate: func(c *Config) {
				c.Forwards = []ForwardConfig{{Name: "bad", Listen: "127.0.0.1:18001", Target: "203.0.113.99:443"}}
			},
			wantErr: "must be a loopback",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig(RoleKharej)
			cfg.ApplyDefaults()
			tc.mutate(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestResolveKCPParams(t *testing.T) {
	t.Run("all 6 profiles resolve to exact Iran BDP parameters", func(t *testing.T) {
		cases := []struct {
			profile string
			want    KCPParams
		}{
			{
				profile: ProfileEco,
				want: KCPParams{
					NoDelay: 0, Interval: 35, Resend: 2, NC: 1,
					SndWnd: 256, RcvWnd: 256, DataShards: 0, ParityShards: 0,
					DSCP: 0, ACKNoDelay: false,
					SmuxBuf: 2 * 1024 * 1024, StreamBuf: 512 * 1024,
				},
			},
			{
				profile: ProfileBalanced,
				want: KCPParams{
					NoDelay: 1, Interval: 20, Resend: 2, NC: 1,
					SndWnd: 1024, RcvWnd: 1024, DataShards: 0, ParityShards: 0,
					DSCP: 0, ACKNoDelay: false,
					SmuxBuf: 4 * 1024 * 1024, StreamBuf: 1 * 1024 * 1024,
				},
			},
			{
				profile: ProfileGaming,
				want: KCPParams{
					NoDelay: 1, Interval: 10, Resend: 2, NC: 1,
					SndWnd: 512, RcvWnd: 512, DataShards: 4, ParityShards: 1,
					DSCP: 0, ACKNoDelay: true,
					SmuxBuf: 4 * 1024 * 1024, StreamBuf: 2 * 1024 * 1024,
				},
			},
			{
				profile: ProfileThroughput,
				want: KCPParams{
					NoDelay: 1, Interval: 15, Resend: 2, NC: 1,
					SndWnd: 2048, RcvWnd: 2048, DataShards: 0, ParityShards: 0,
					DSCP: 0, ACKNoDelay: true,
					SmuxBuf: 8 * 1024 * 1024, StreamBuf: 2 * 1024 * 1024,
				},
			},
			{
				profile: ProfileRescue,
				want: KCPParams{
					NoDelay: 1, Interval: 15, Resend: 2, NC: 1,
					SndWnd: 512, RcvWnd: 512, DataShards: 10, ParityShards: 3,
					DSCP: 0, ACKNoDelay: true,
					SmuxBuf: 4 * 1024 * 1024, StreamBuf: 2 * 1024 * 1024,
				},
			},
		}

		for _, tc := range cases {
			got, err := (TransportConfig{Profile: tc.profile}).ResolveKCPParams()
			if err != nil {
				t.Fatalf("profile %q failed: %v", tc.profile, err)
			}
			if got != tc.want {
				t.Errorf("profile %q mismatch:\ngot:  %+v\nwant: %+v", tc.profile, got, tc.want)
			}
		}
	})

	custom, err := (TransportConfig{
		Profile: ProfileCustom,
		KCP: KCPOverride{
			NoDelay:      IntPtr(0),
			Interval:     IntPtr(35),
			NC:           IntPtr(0),
			DataShards:   IntPtr(8),
			ParityShards: IntPtr(2),
			SndWnd:       IntPtr(384),
			RcvWnd:       IntPtr(384),
			ACKNoDelay:   BoolPtr(true),
		},
	}).ResolveKCPParams()
	if err != nil {
		t.Fatalf("custom profile failed: %v", err)
	}
	if custom.NoDelay != 0 || custom.Interval != 35 || custom.DataShards != 8 || custom.ParityShards != 2 || custom.SndWnd != 384 || !custom.ACKNoDelay {
		t.Errorf("unexpected custom resolved params: %+v", custom)
	}

	// Half-configured FEC must fail.
	_, err = (TransportConfig{
		Profile: ProfileCustom,
		KCP: KCPOverride{
			DataShards: IntPtr(10),
		},
	}).ResolveKCPParams()
	if err == nil {
		t.Fatal("expected error when data_shards > 0 and parity_shards == 0")
	}

	// Unknown profile must fail.
	if _, err := (TransportConfig{Profile: "turbo"}).ResolveKCPParams(); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestConfigWarnings(t *testing.T) {
	cfg := validBaseConfig(RoleIran)
	cfg.Forwards = []ForwardConfig{
		{Name: "lan-bridge", Listen: "10.0.0.5:18001", Target: "127.0.0.1:28001"},
	}
	cfg.Transport.KCP.DSCP = IntPtr(46)
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected private LAN listen with warning to still validate, got: %v", err)
	}
	warns := cfg.Warnings()
	if len(warns) != 2 {
		t.Fatalf("expected 2 warnings (non-loopback forward + non-zero DSCP), got %d: %v", len(warns), warns)
	}
}

func TestForwardProtocolAndAllowedTargets(t *testing.T) {
	t.Run("forward protocol defaults to tcp and allows udp on same listen port", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.Forwards = []ForwardConfig{
			{Name: "game-tcp", Listen: "127.0.0.1:18001", Target: "127.0.0.1:28001"},
			{Name: "game-udp", Protocol: "udp", Listen: "127.0.0.1:18001", Target: "127.0.0.1:28001"},
		}
		cfg.ApplyDefaults()
		if cfg.Forwards[0].Protocol != ProtoTCP {
			t.Fatalf("expected default protocol tcp, got %q", cfg.Forwards[0].Protocol)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected tcp+udp on same port to validate, got: %v", err)
		}
	})

	t.Run("reject unsupported forward protocol", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.Forwards = []ForwardConfig{
			{Name: "bad-proto", Protocol: "sctp", Listen: "127.0.0.1:18001", Target: "127.0.0.1:28001"},
		}
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), ".protocol must be") {
			t.Fatalf("expected protocol validation error, got: %v", err)
		}
	})

	t.Run("allowed_targets rejects public IP and enforces exact allowlist", func(t *testing.T) {
		cfg := validBaseConfig(RoleKharej)
		cfg.AllowedTargets = []string{"8.8.8.8:53"}
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "allowed_targets[0]") {
			t.Fatalf("expected public IP in allowed_targets to fail validation, got: %v", err)
		}

		cfg.AllowedTargets = []string{"127.0.0.1:28001", "[::1]:28002"}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid loopback allowed_targets, got: %v", err)
		}
		if !cfg.IsTargetAllowed("127.0.0.1:28001") {
			t.Error("expected explicitly allowlisted IPv4 loopback target to be allowed")
		}
		if !cfg.IsTargetAllowed("[::1]:28002") {
			t.Error("expected explicitly allowlisted IPv6 loopback target to be allowed")
		}
		if cfg.IsTargetAllowed("127.0.0.1:22") {
			t.Error("expected non-allowlisted loopback port to be denied")
		}
		if cfg.IsTargetAllowed("1.1.1.1:443") {
			t.Error("expected public IP target to be denied")
		}
		if cfg.IsTargetAllowed("localhost:28001") {
			t.Error("expected hostname target to be denied")
		}
	})

	t.Run("empty allowed_targets enforces loopback-only fail-closed guard", func(t *testing.T) {
		cfg := validBaseConfig(RoleKharej)
		cfg.AllowedTargets = nil
		cfg.Forwards = []ForwardConfig{
			{Name: "xray", Listen: "127.0.0.1:18001", Target: "127.0.0.1:28001"},
		}
		cfg.ApplyDefaults()
		if !cfg.IsTargetAllowed("127.0.0.1:28001") {
			t.Error("expected configured loopback forward target to be allowed")
		}
		if cfg.IsTargetAllowed("127.0.0.1:22") {
			t.Error("expected unconfigured loopback port to be denied when forwards are configured")
		}
		if cfg.IsTargetAllowed("10.0.0.5:28001") {
			t.Error("expected non-loopback private IP to be denied when allowed_targets is empty")
		}
		if cfg.IsTargetAllowed("93.184.216.34:443") {
			t.Error("expected public IP to be denied")
		}

		// When both allowed_targets and forwards are empty: loopback-only guard.
		cfg.Forwards = nil
		if !cfg.IsTargetAllowed("127.0.0.1:443") || !cfg.IsTargetAllowed("[::1]:443") {
			t.Error("expected loopback target to be allowed under loopback-only guard")
		}
		if cfg.IsTargetAllowed("10.0.0.5:443") || cfg.IsTargetAllowed("8.8.8.8:443") {
			t.Error("expected non-loopback targets to be denied under loopback-only guard")
		}
	})
}

func TestStealthModesValidation(t *testing.T) {
	t.Run("accepts tls13_real, stateless_psk, and auto", func(t *testing.T) {
		for _, mode := range []string{StealthModeTLS13Real, StealthModeStatelessPSK, StealthModeAuto} {
			cfg := validBaseConfig(RoleKharej)
			cfg.Stealth.Mode = mode
			cfg.ApplyDefaults()
			if err := cfg.Validate(); err != nil {
				t.Errorf("kharej stealth.mode=%q failed validation: %v", mode, err)
			}
			cfgIran := validBaseConfig(RoleIran)
			cfgIran.Stealth.Mode = mode
			cfgIran.ApplyDefaults()
			if err := cfgIran.Validate(); err != nil {
				t.Errorf("iran stealth.mode=%q failed validation: %v", mode, err)
			}
		}
	})

	t.Run("stateless_psk allows kharej without cert_file/key_file or sni", func(t *testing.T) {
		cfg := validBaseConfig(RoleKharej)
		cfg.Stealth.Mode = StealthModeStatelessPSK
		cfg.Stealth.CertFile = ""
		cfg.Stealth.KeyFile = ""
		cfg.Stealth.SNI = ""
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected kharej stateless_psk without cert/key/sni to validate, got: %v", err)
		}
	})

	t.Run("auto mode still requires kharej cert_file/key_file", func(t *testing.T) {
		cfg := validBaseConfig(RoleKharej)
		cfg.Stealth.Mode = StealthModeAuto
		cfg.Stealth.CertFile = ""
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "stealth.cert_file") {
			t.Fatalf("expected cert_file error for kharej auto mode, got: %v", err)
		}
	})

	t.Run("rejects unknown stealth.mode", func(t *testing.T) {
		cfg := validBaseConfig(RoleIran)
		cfg.Stealth.Mode = "plaintext_raw"
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "stealth.mode") {
			t.Fatalf("expected stealth.mode validation error, got: %v", err)
		}
	})
}
