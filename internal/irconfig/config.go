package irconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

const (
	RoleKharej = "kharej"
	RoleIran   = "iran"

	ModeDual = "dual"
	ModeIPv6 = "ipv6"
	ModeIPv4 = "ipv4"

	StealthModeTLS13Real    = "tls13_real"
	StealthModeStatelessPSK = "stateless_psk"
	StealthModeAuto         = "auto"

	DesyncStrategyNone          = "none"
	DesyncStrategyAuto          = "auto"
	DesyncStrategySplitDisorder = "split_disorder"
	DesyncStrategyTTLPoison     = "ttl_poison"
	DesyncStrategyCustomFlags   = "custom_flags"

	DesyncPoisonModeTTL    = "ttl"
	DesyncPoisonModeBadSum = "badsum"

	DefaultDesyncPoisonTTL = 5
	MinDesyncPoisonTTL     = 1
	MaxDesyncPoisonTTL     = 16

	CipherAuto             = "auto"
	CipherAES128GCM        = "aes128gcm"
	CipherChaCha20Poly1305 = "chacha20poly1305"

	UDPModeDatagram = "datagram"
	UDPModeStream   = "stream"

	EngineV2        = "v2"
	EngineLegacyKCP = "legacy_kcp"

	FirewallBackendAuto     = "auto"
	FirewallBackendEBPF     = "ebpf"
	FirewallBackendNFTables = "nftables"

	MultipathModeOff       = "off"
	MultipathModeAuto      = "auto"
	MultipathModeStripe    = "stripe"
	MultipathModeRedundant = "redundant"

	RecordCoalesceAuto = "auto"
	RecordCoalesceOff  = "off"

	ProfileEco        = "eco"
	ProfileBalanced   = "balanced"
	ProfileGaming     = "gaming"
	ProfileThroughput = "throughput"
	ProfileRescue     = "rescue"
	ProfileCustom     = "custom"

	ProtoTCP = "tcp"
	ProtoUDP = "udp"

	AutoValue = "auto"

	DefaultMTUIPv4             = 1320
	DefaultMTUIPv6             = 1200
	DefaultReplayWindowSec     = 60
	DefaultInitialPadPkts      = 8
	DefaultPadMinBytes         = 32
	DefaultPadMaxBytes         = 256
	DefaultCoalesceMaxSegments = 3
	DefaultControlPadMaxBytes  = 64
	DefaultIPv6Stripes         = 1
	MaxIPv6Stripes             = 4
	DefaultPoolSessions        = 2
	DefaultProbeInterval    = 5 * time.Second
	DefaultDownThreshold    = 3
	DefaultRecoverCooldown  = 60 * time.Second
	DefaultIdleCloseMin     = 90 * time.Second
	DefaultIdleCloseMax     = 240 * time.Second
	DefaultKeepaliveMin     = 15 * time.Second
	DefaultKeepaliveMax     = 45 * time.Second
	DefaultRotateMinDur     = 20 * time.Minute
	DefaultRotateMaxDur     = 45 * time.Minute
	MinRotateMaxBytes       = uint64(1 << 20) // 1 MiB
	PSKByteLength           = 32
	MaxLinuxInterfaceLength = 15
)

var (
	instanceSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	dnsLabelRe     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// Duration wraps time.Duration so YAML marshals and unmarshals human-readable
// Go duration strings such as "5s", "20m", or "1h30m".
type Duration struct {
	time.Duration
}

// D constructs a Duration value.
func D(d time.Duration) Duration {
	return Duration{Duration: d}
}

// MarshalText encodes the duration as a Go duration string.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(d.Duration.String()), nil
}

// UnmarshalText parses a Go duration string (e.g., "5s", "20m").
func (d *Duration) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	if s == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// BoolPtr returns a pointer to v (helper for optional boolean fields with true defaults).
func BoolPtr(v bool) *bool { return &v }

// IntPtr returns a pointer to v (helper for optional integer fields where 0 is meaningful).
func IntPtr(v int) *int { return &v }

// Config is the root production YAML configuration for a single paqet-ir instance.
type Config struct {
	Role           string          `yaml:"role"`
	Instance       string          `yaml:"instance"`
	Network        NetworkConfig   `yaml:"network"`
	Firewall       FirewallConfig  `yaml:"firewall,omitempty"`
	Stealth        StealthConfig   `yaml:"stealth"`
	Pool           PoolConfig      `yaml:"pool"`
	Transport      TransportConfig `yaml:"transport"`
	Forwards       []ForwardConfig `yaml:"forwards,omitempty"`
	AllowedTargets []string        `yaml:"allowed_targets,omitempty"`
	Status         StatusConfig    `yaml:"status"`
}

// FirewallConfig selects the kernel TCP RST suppression backend:
// "auto" (default: prefer pure-Go eBPF TCX egress guard with automatic fallback to nftables),
// "ebpf" (require eBPF TCX egress guard), or "nftables" (legacy isolated nftables/iptables only).
type FirewallConfig struct {
	Backend string `yaml:"backend,omitempty"`
}

// EffectiveBackend returns the configured firewall backend ("auto" default, "ebpf", or "nftables").
func (f FirewallConfig) EffectiveBackend() string {
	b := strings.ToLower(strings.TrimSpace(f.Backend))
	if b == "" {
		return FirewallBackendAuto
	}
	return b
}

// NetworkConfig defines L2/L3 network discovery, dual-stack endpoints, MTU, multipath striping, and failover hysteresis.
type NetworkConfig struct {
	Interface        string          `yaml:"interface"`
	Mode             string          `yaml:"mode"`
	PreferIPv6       *bool           `yaml:"prefer_ipv6,omitempty"`
	LocalIPv4        string          `yaml:"local_ipv4,omitempty"`
	LocalIPv6        string          `yaml:"local_ipv6,omitempty"`
	PeerIPv4         string          `yaml:"peer_ipv4,omitempty"`
	PeerIPv6         string          `yaml:"peer_ipv6,omitempty"`
	TunnelPort       uint16          `yaml:"tunnel_port"`
	IPv6RotationCIDR string          `yaml:"ipv6_rotation_cidr,omitempty"`
	MTUIPv4          int             `yaml:"mtu_ipv4"`
	MTUIPv6          int             `yaml:"mtu_ipv6"`
	Failover         FailoverConfig  `yaml:"failover"`
	Multipath        MultipathConfig `yaml:"multipath,omitempty"`
}

// MultipathConfig configures Active-Active Multi-Path & Multi-IPv6 /64 striping.
type MultipathConfig struct {
	Enabled       bool   `yaml:"enabled,omitempty"`
	Mode          string `yaml:"mode,omitempty"`            // "off" | "auto" | "stripe" | "redundant"
	IPv6Stripes   int    `yaml:"ipv6_stripes,omitempty"`    // 1..4 distinct source IPs from ipv6_rotation_cidr
	BondDualStack bool   `yaml:"bond_dual_stack,omitempty"` // bond IPv6 + IPv4 simultaneously when both peers exist
}

// EffectiveMode returns the active multipath scheduling mode ("off", "auto", "stripe", or "redundant").
func (m MultipathConfig) EffectiveMode() string {
	mode := strings.ToLower(strings.TrimSpace(m.Mode))
	if !m.Enabled {
		if mode == "" || mode == MultipathModeOff {
			return MultipathModeOff
		}
		return MultipathModeOff
	}
	if mode == "" {
		return MultipathModeAuto
	}
	return mode
}

// EffectiveIPv6Stripes returns the configured IPv6 stripe count (defaults to 1).
func (m MultipathConfig) EffectiveIPv6Stripes() int {
	if m.IPv6Stripes <= 0 {
		return DefaultIPv6Stripes
	}
	return m.IPv6Stripes
}

// PreferIPv6Enabled returns true if IPv6 is preferred in dual-stack mode (defaults to true).
func (n NetworkConfig) PreferIPv6Enabled() bool {
	if n.PreferIPv6 == nil {
		return true
	}
	return *n.PreferIPv6
}

// FailoverConfig tunes dual-stack IPv6/IPv4 automatic failover hysteresis.
type FailoverConfig struct {
	ProbeInterval   Duration `yaml:"probe_interval"`
	DownThreshold   int      `yaml:"down_threshold"`
	RecoverCooldown Duration `yaml:"recover_cooldown"`
}

// StealthConfig governs TLS 1.3 handshake camouflage, anti-replay, padding, coalescing, idle silence, and RST canary.
type StealthConfig struct {
	Mode                string     `yaml:"mode"`
	Cipher              string     `yaml:"cipher,omitempty"`
	SNI                 string     `yaml:"sni"`
	UTLSFingerprint     string     `yaml:"utls_fingerprint"`
	PSK                 string     `yaml:"psk"`
	ReplayWindowSec     int        `yaml:"replay_window_sec"`
	CertFile            string     `yaml:"cert_file,omitempty"`
	KeyFile             string     `yaml:"key_file,omitempty"`
	FallbackAddr        string     `yaml:"fallback_addr,omitempty"`
	InitialPadPackets   *int       `yaml:"initial_pad_packets,omitempty"`
	PadMinBytes         int        `yaml:"pad_min_bytes"`
	PadMaxBytes         int        `yaml:"pad_max_bytes"`
	RecordCoalesce      string       `yaml:"record_coalesce,omitempty"`
	CoalesceMaxSegments int          `yaml:"coalesce_max_segments,omitempty"`
	ControlPadMaxBytes  *int         `yaml:"control_pad_max_bytes,omitempty"`
	Desync              DesyncConfig `yaml:"desync,omitempty"`
	Idle                IdleConfig   `yaml:"idle"`
	RSTCanary           *bool        `yaml:"rst_canary,omitempty"`
}

// DesyncConfig configures the programmable raw-packet anti-DPI desync engine & Auto-Puncher.
type DesyncConfig struct {
	Strategy     string   `yaml:"strategy,omitempty"`      // "none" (default) | "auto" | "split_disorder" | "ttl_poison" | "custom_flags"
	PoisonTTL    int      `yaml:"poison_ttl,omitempty"`    // 1..16 (default 5)
	PoisonMode   string   `yaml:"poison_mode,omitempty"`   // "ttl" (default) | "badsum"
	SplitOffset  int      `yaml:"split_offset,omitempty"`  // 0 = auto-SNI split; >0 = explicit byte offset
	FlagSchedule []string `yaml:"flag_schedule,omitempty"` // e.g., ["PA", "A", "FPA", "PA+ECE"]
}

// EffectiveStrategy returns the configured desync strategy (defaults to "none").
func (d DesyncConfig) EffectiveStrategy() string {
	s := strings.ToLower(strings.TrimSpace(d.Strategy))
	if s == "" {
		return DesyncStrategyNone
	}
	return s
}

// EffectivePoisonTTL returns the configured decoy TTL/HopLimit (defaults to 5).
func (d DesyncConfig) EffectivePoisonTTL() int {
	if d.PoisonTTL <= 0 {
		return DefaultDesyncPoisonTTL
	}
	return d.PoisonTTL
}

// EffectivePoisonMode returns the configured ttl_poison mode ("ttl" default, or "badsum").
func (d DesyncConfig) EffectivePoisonMode() string {
	m := strings.ToLower(strings.TrimSpace(d.PoisonMode))
	if m == "" {
		return DesyncPoisonModeTTL
	}
	return m
}

// EffectiveRecordCoalesce returns the configured adaptive burst record coalescing mode ("auto" default, or "off").
func (s StealthConfig) EffectiveRecordCoalesce() string {
	m := strings.ToLower(strings.TrimSpace(s.RecordCoalesce))
	if m == "" {
		return RecordCoalesceAuto
	}
	return m
}

// EffectiveCoalesceMaxSegments returns the maximum TCP segments per coalesced TLS record (default 3, range 2..4).
func (s StealthConfig) EffectiveCoalesceMaxSegments() int {
	if s.CoalesceMaxSegments <= 0 {
		return DefaultCoalesceMaxSegments
	}
	return s.CoalesceMaxSegments
}

// EffectiveControlPadMaxBytes returns the maximum randomized padding added to small (<256B) packets (default 64, 0 disables).
func (s StealthConfig) EffectiveControlPadMaxBytes() int {
	if s.ControlPadMaxBytes == nil {
		return DefaultControlPadMaxBytes
	}
	return *s.ControlPadMaxBytes
}

// EffectiveCipher returns the configured AEAD cipher preference (defaults to "auto").
func (s StealthConfig) EffectiveCipher() string {
	c := strings.ToLower(strings.TrimSpace(s.Cipher))
	if c == "" {
		return CipherAuto
	}
	return c
}

// InitialPadPacketsCount returns the configured initial padded packet count (defaults to 8).
func (s StealthConfig) InitialPadPacketsCount() int {
	if s.InitialPadPackets == nil {
		return DefaultInitialPadPkts
	}
	return *s.InitialPadPackets
}

// RSTCanaryEnabled returns true if the startup RST-leak canary is enabled (defaults to true).
func (s StealthConfig) RSTCanaryEnabled() bool {
	if s.RSTCanary == nil {
		return true
	}
	return *s.RSTCanary
}

// DecodePSK decodes the configured 32-byte PSK from hex (64 chars) or base64 (std/raw/url).
func (s StealthConfig) DecodePSK() ([]byte, error) {
	return DecodePSK(s.PSK)
}

// IdleConfig configures Zero-Idle-Chatter behavior and randomized active keepalives.
type IdleConfig struct {
	ZeroChatter  *bool    `yaml:"zero_chatter,omitempty"`
	IdleCloseMin Duration `yaml:"idle_close_min"`
	IdleCloseMax Duration `yaml:"idle_close_max"`
	KeepaliveMin Duration `yaml:"keepalive_min"`
	KeepaliveMax Duration `yaml:"keepalive_max"`
}

// ZeroChatterEnabled returns true if zero-idle-chatter mode is active (defaults to true).
func (i IdleConfig) ZeroChatterEnabled() bool {
	if i.ZeroChatter == nil {
		return true
	}
	return *i.ZeroChatter
}

// PoolConfig configures multi-session concurrency and randomized proactive rotation.
type PoolConfig struct {
	Sessions          int      `yaml:"sessions"`
	RotateMinDuration Duration `yaml:"rotate_min_duration"`
	RotateMaxDuration Duration `yaml:"rotate_max_duration"`
	RotateMaxBytes    uint64   `yaml:"rotate_max_bytes,omitempty"`
}

// TransportConfig selects the transport engine ("v2" default native irproto, or "legacy_kcp"),
// Iran-tuned profile, adaptive packet pacing, UDP datagram bypass mode, PLPMTUD, and optional KCP overrides.
type TransportConfig struct {
	Engine          string      `yaml:"engine,omitempty"`
	Profile         string      `yaml:"profile"`
	PacingEnabled   *bool       `yaml:"pacing_enabled,omitempty"`
	MaxRateMbps     float64     `yaml:"max_rate_mbps,omitempty"`
	MinSurvivalMbps float64     `yaml:"min_survival_mbps,omitempty"`
	UDPMode         string      `yaml:"udp_mode,omitempty"`
	PLPMTUDEnabled  *bool       `yaml:"plpmtud_enabled,omitempty"`
	KCP             KCPOverride `yaml:"kcp,omitempty"`
}

// EffectiveEngine returns the configured transport engine ("v2" default, or "legacy_kcp").
func (t TransportConfig) EffectiveEngine() string {
	e := strings.ToLower(strings.TrimSpace(t.Engine))
	if e == "" {
		return EngineV2
	}
	return e
}

// PacingEnabledValue returns true if adaptive TX packet pacing is enabled (defaults to true).
func (t TransportConfig) PacingEnabledValue() bool {
	if t.PacingEnabled == nil {
		return true
	}
	return *t.PacingEnabled
}

// EffectiveUDPMode returns the configured UDP forwarding mode ("datagram" default, or "stream").
func (t TransportConfig) EffectiveUDPMode() string {
	m := strings.ToLower(strings.TrimSpace(t.UDPMode))
	if m == "" {
		return UDPModeDatagram
	}
	return m
}

// PLPMTUDEnabledValue returns true if in-band RFC 8899 PLPMTUD is enabled.
// Emergency Rule: automatically disabled in "rescue" profile to stay locked at safe base MTU.
func (t TransportConfig) PLPMTUDEnabledValue() bool {
	if t.Profile == ProfileRescue {
		return false
	}
	if t.PLPMTUDEnabled == nil {
		return true
	}
	return *t.PLPMTUDEnabled
}

// KCPOverride holds optional per-parameter KCP and smux overrides.
// Pointer fields allow explicitly specifying 0 or false (e.g., nc=0, data_shards=0, dscp=0, ack_nodelay=false).
type KCPOverride struct {
	NoDelay      *int  `yaml:"nodelay,omitempty"`
	Interval     *int  `yaml:"interval,omitempty"`
	Resend       *int  `yaml:"resend,omitempty"`
	NC           *int  `yaml:"nc,omitempty"`
	SndWnd       *int  `yaml:"sndwnd,omitempty"`
	RcvWnd       *int  `yaml:"rcvwnd,omitempty"`
	DataShards   *int  `yaml:"data_shards,omitempty"`
	ParityShards *int  `yaml:"parity_shards,omitempty"`
	DSCP         *int  `yaml:"dscp,omitempty"`
	ACKNoDelay   *bool `yaml:"ack_nodelay,omitempty"`
	SmuxBuf      *int  `yaml:"smux_buf,omitempty"`
	StreamBuf    *int  `yaml:"stream_buf,omitempty"`
}

// KCPParams is the fully resolved, validated KCP and smux parameter set.
type KCPParams struct {
	NoDelay      int
	Interval     int
	Resend       int
	NC           int
	SndWnd       int
	RcvWnd       int
	DataShards   int
	ParityShards int
	DSCP         int
	ACKNoDelay   bool
	SmuxBuf      int
	StreamBuf    int
}

// ForwardConfig defines a single encrypted loopback bridge mapping.
type ForwardConfig struct {
	Name     string `yaml:"name"`
	Protocol string `yaml:"protocol,omitempty"` // "tcp" (default) or "udp"
	Listen   string `yaml:"listen"`
	Target   string `yaml:"target"`
}

// StatusConfig defines the optional loopback-only JSON status endpoint.
type StatusConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen,omitempty"`
}

// Load reads a YAML file from path, applies defaults, and validates the configuration.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("irconfig: read %q: %w", path, err)
	}
	return Parse(data)
}

// Parse unmarshals YAML bytes with strict field checking, applies defaults, and validates.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.UnmarshalWithOptions(data, &cfg, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("irconfig: parse yaml: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save applies defaults, validates, marshals to YAML, and writes the file with 0600 permissions.
func (c *Config) Save(path string) error {
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("irconfig: marshal yaml: %w", err)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		data = append(data, '\n')
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("irconfig: write %q: %w", path, err)
	}
	return nil
}

// ApplyDefaults populates safe, zero-hardcode defaults for all omitted fields.
// It never assigns hardcoded ports, IP addresses, domain names, or NIC names.
func (c *Config) ApplyDefaults() {
	// Network defaults
	if strings.TrimSpace(c.Network.Interface) == "" {
		c.Network.Interface = AutoValue
	}
	if strings.TrimSpace(c.Network.Mode) == "" {
		c.Network.Mode = ModeDual
	}
	if c.Network.PreferIPv6 == nil {
		c.Network.PreferIPv6 = BoolPtr(true)
	}
	if strings.TrimSpace(c.Network.LocalIPv4) == "" {
		c.Network.LocalIPv4 = AutoValue
	}
	if strings.TrimSpace(c.Network.LocalIPv6) == "" {
		c.Network.LocalIPv6 = AutoValue
	}
	if c.Network.MTUIPv4 == 0 {
		c.Network.MTUIPv4 = DefaultMTUIPv4
	}
	if c.Network.MTUIPv6 == 0 {
		c.Network.MTUIPv6 = DefaultMTUIPv6
	}
	if c.Network.Failover.ProbeInterval.Duration == 0 {
		c.Network.Failover.ProbeInterval = D(DefaultProbeInterval)
	}
	if c.Network.Failover.DownThreshold == 0 {
		c.Network.Failover.DownThreshold = DefaultDownThreshold
	}
	if c.Network.Failover.RecoverCooldown.Duration == 0 {
		c.Network.Failover.RecoverCooldown = D(DefaultRecoverCooldown)
	}
	if strings.TrimSpace(c.Network.Multipath.Mode) != "" {
		c.Network.Multipath.Mode = strings.ToLower(strings.TrimSpace(c.Network.Multipath.Mode))
	} else if c.Network.Multipath.Enabled {
		c.Network.Multipath.Mode = MultipathModeAuto
	}
	if c.Network.Multipath.Enabled && c.Network.Multipath.IPv6Stripes == 0 && strings.TrimSpace(c.Network.IPv6RotationCIDR) != "" {
		c.Network.Multipath.IPv6Stripes = 2
	}

	// Firewall defaults
	if strings.TrimSpace(c.Firewall.Backend) != "" {
		c.Firewall.Backend = strings.ToLower(strings.TrimSpace(c.Firewall.Backend))
	}

	// Stealth defaults
	if strings.TrimSpace(c.Stealth.Mode) == "" {
		c.Stealth.Mode = StealthModeTLS13Real
	}
	if strings.TrimSpace(c.Stealth.Cipher) == "" {
		c.Stealth.Cipher = CipherAuto
	} else {
		c.Stealth.Cipher = strings.ToLower(strings.TrimSpace(c.Stealth.Cipher))
	}
	if strings.TrimSpace(c.Stealth.UTLSFingerprint) == "" {
		c.Stealth.UTLSFingerprint = "chrome"
	}
	if c.Stealth.ReplayWindowSec == 0 {
		c.Stealth.ReplayWindowSec = DefaultReplayWindowSec
	}
	if c.Stealth.InitialPadPackets == nil {
		c.Stealth.InitialPadPackets = IntPtr(DefaultInitialPadPkts)
	}
	if c.Stealth.PadMinBytes == 0 && c.Stealth.PadMaxBytes == 0 && c.Stealth.InitialPadPacketsCount() > 0 {
		c.Stealth.PadMinBytes = DefaultPadMinBytes
		c.Stealth.PadMaxBytes = DefaultPadMaxBytes
	}
	if strings.TrimSpace(c.Stealth.RecordCoalesce) != "" {
		c.Stealth.RecordCoalesce = strings.ToLower(strings.TrimSpace(c.Stealth.RecordCoalesce))
	}
	if strings.TrimSpace(c.Stealth.Desync.Strategy) != "" {
		c.Stealth.Desync.Strategy = strings.ToLower(strings.TrimSpace(c.Stealth.Desync.Strategy))
	}
	if strings.TrimSpace(c.Stealth.Desync.PoisonMode) != "" {
		c.Stealth.Desync.PoisonMode = strings.ToLower(strings.TrimSpace(c.Stealth.Desync.PoisonMode))
	}
	if c.Stealth.Idle.ZeroChatter == nil {
		c.Stealth.Idle.ZeroChatter = BoolPtr(true)
	}
	if c.Stealth.Idle.IdleCloseMin.Duration == 0 {
		c.Stealth.Idle.IdleCloseMin = D(DefaultIdleCloseMin)
	}
	if c.Stealth.Idle.IdleCloseMax.Duration == 0 {
		c.Stealth.Idle.IdleCloseMax = D(DefaultIdleCloseMax)
	}
	if c.Stealth.Idle.KeepaliveMin.Duration == 0 {
		c.Stealth.Idle.KeepaliveMin = D(DefaultKeepaliveMin)
	}
	if c.Stealth.Idle.KeepaliveMax.Duration == 0 {
		c.Stealth.Idle.KeepaliveMax = D(DefaultKeepaliveMax)
	}
	if c.Stealth.RSTCanary == nil {
		c.Stealth.RSTCanary = BoolPtr(true)
	}

	// Pool defaults
	if c.Pool.Sessions == 0 {
		c.Pool.Sessions = DefaultPoolSessions
	}
	if c.Pool.RotateMinDuration.Duration == 0 {
		c.Pool.RotateMinDuration = D(DefaultRotateMinDur)
	}
	if c.Pool.RotateMaxDuration.Duration == 0 {
		c.Pool.RotateMaxDuration = D(DefaultRotateMaxDur)
	}

	// Transport defaults
	if strings.TrimSpace(c.Transport.Engine) != "" {
		c.Transport.Engine = strings.ToLower(strings.TrimSpace(c.Transport.Engine))
	}
	if strings.TrimSpace(c.Transport.Profile) == "" {
		c.Transport.Profile = ProfileBalanced
	}
	if strings.TrimSpace(c.Transport.UDPMode) == "" {
		c.Transport.UDPMode = UDPModeDatagram
	} else {
		c.Transport.UDPMode = strings.ToLower(strings.TrimSpace(c.Transport.UDPMode))
	}

	// Forwards defaults
	for i := range c.Forwards {
		proto := strings.ToLower(strings.TrimSpace(c.Forwards[i].Protocol))
		if proto == "" {
			proto = ProtoTCP
		}
		c.Forwards[i].Protocol = proto
	}
}

// ResolveKCPParams expands the configured transport profile and overlays any explicit KCP overrides.
func (t TransportConfig) ResolveKCPParams() (KCPParams, error) {
	var p KCPParams
	switch t.Profile {
	case ProfileEco:
		// Metered Iran VPS traffic: conservative 40ms tick, resend=3, compact wnd=256
		// harmonized with adaptive packet pacing for minimal wire overhead.
		p = KCPParams{
			NoDelay:      0,
			Interval:     40,
			Resend:       3,
			NC:           1,
			SndWnd:       256,
			RcvWnd:       256,
			DataShards:   0,
			ParityShards: 0,
			DSCP:         0,
			ACKNoDelay:   false,
			SmuxBuf:      2 * 1024 * 1024,
			StreamBuf:    512 * 1024,
		}
	case ProfileBalanced, ProfileCustom:
		// Default daily multi-user relay harmonized with adaptive packet pacing:
		// NoDelay=0 + ACKNoDelay=false (batched ACKs) + Resend=3 eliminates spurious
		// RTO and ACK-loss retransmit amplification on 90ms+ / 3-5% loss WAN links
		// while SndWnd=512 / RcvWnd=1024 sustains high BDP throughput without bufferbloat.
		// Also serves as the baseline for "custom" overrides.
		p = KCPParams{
			NoDelay:      0,
			Interval:     20,
			Resend:       3,
			NC:           1,
			SndWnd:       512,
			RcvWnd:       1024,
			DataShards:   0,
			ParityShards: 0,
			DSCP:         0,
			ACKNoDelay:   false,
			SmuxBuf:      4 * 1024 * 1024,
			StreamBuf:    1 * 1024 * 1024,
		}
	case ProfileGaming:
		// Lowest p99 jitter and fast loss recovery (4:1 FEC) harmonized with smooth pacing.
		p = KCPParams{
			NoDelay:      1,
			Interval:     10,
			Resend:       2,
			NC:           1,
			SndWnd:       384,
			RcvWnd:       512,
			DataShards:   4,
			ParityShards: 1,
			DSCP:         0,
			ACKNoDelay:   true,
			SmuxBuf:      4 * 1024 * 1024,
			StreamBuf:    2 * 1024 * 1024,
		}
	case ProfileThroughput:
		// Maximum sustained throughput on long-haul high-BDP routes (e.g., Iran <-> EU/US)
		// paired with adaptive packet pacing to eliminate tail-drop bursts.
		p = KCPParams{
			NoDelay:      1,
			Interval:     20,
			Resend:       2,
			NC:           1,
			SndWnd:       1536,
			RcvWnd:       2048,
			DataShards:   0,
			ParityShards: 0,
			DSCP:         0,
			ACKNoDelay:   true,
			SmuxBuf:      8 * 1024 * 1024,
			StreamBuf:    2 * 1024 * 1024,
		}
	case ProfileRescue:
		// Aggressive recovery with Reed-Solomon FEC (10:3) for heavy packet-loss / severe throttling.
		p = KCPParams{
			NoDelay:      1,
			Interval:     15,
			Resend:       2,
			NC:           1,
			SndWnd:       512,
			RcvWnd:       512,
			DataShards:   10,
			ParityShards: 3,
			DSCP:         0,
			ACKNoDelay:   true,
			SmuxBuf:      4 * 1024 * 1024,
			StreamBuf:    2 * 1024 * 1024,
		}
	default:
		return KCPParams{}, fmt.Errorf("transport.profile must be one of %q, %q, %q, %q, %q, %q (got %q)",
			ProfileEco, ProfileBalanced, ProfileGaming, ProfileThroughput, ProfileRescue, ProfileCustom, t.Profile)
	}

	// Overlay explicit overrides if provided.
	if t.KCP.NoDelay != nil {
		p.NoDelay = *t.KCP.NoDelay
	}
	if t.KCP.Interval != nil {
		p.Interval = *t.KCP.Interval
	}
	if t.KCP.Resend != nil {
		p.Resend = *t.KCP.Resend
	}
	if t.KCP.NC != nil {
		p.NC = *t.KCP.NC
	}
	if t.KCP.SndWnd != nil {
		p.SndWnd = *t.KCP.SndWnd
	}
	if t.KCP.RcvWnd != nil {
		p.RcvWnd = *t.KCP.RcvWnd
	}
	if t.KCP.DataShards != nil {
		p.DataShards = *t.KCP.DataShards
	}
	if t.KCP.ParityShards != nil {
		p.ParityShards = *t.KCP.ParityShards
	}
	if t.KCP.DSCP != nil {
		p.DSCP = *t.KCP.DSCP
	}
	if t.KCP.ACKNoDelay != nil {
		p.ACKNoDelay = *t.KCP.ACKNoDelay
	}
	if t.KCP.SmuxBuf != nil {
		p.SmuxBuf = *t.KCP.SmuxBuf
	}
	if t.KCP.StreamBuf != nil {
		p.StreamBuf = *t.KCP.StreamBuf
	}

	if err := validateKCPParams(p); err != nil {
		return KCPParams{}, err
	}
	return p, nil
}

func validateKCPParams(p KCPParams) error {
	var errs []error
	if p.NoDelay != 0 && p.NoDelay != 1 {
		errs = append(errs, fmt.Errorf("transport.kcp.nodelay must be 0 or 1 (got %d)", p.NoDelay))
	}
	if p.Interval < 10 || p.Interval > 5000 {
		errs = append(errs, fmt.Errorf("transport.kcp.interval must be in [10, 5000] ms (got %d)", p.Interval))
	}
	if p.Resend < 0 || p.Resend > 10 {
		errs = append(errs, fmt.Errorf("transport.kcp.resend must be in [0, 10] (got %d)", p.Resend))
	}
	if p.NC != 0 && p.NC != 1 {
		errs = append(errs, fmt.Errorf("transport.kcp.nc must be 0 or 1 (got %d)", p.NC))
	}
	if p.SndWnd < 16 || p.SndWnd > 32768 {
		errs = append(errs, fmt.Errorf("transport.kcp.sndwnd must be in [16, 32768] (got %d)", p.SndWnd))
	}
	if p.RcvWnd < 16 || p.RcvWnd > 32768 {
		errs = append(errs, fmt.Errorf("transport.kcp.rcvwnd must be in [16, 32768] (got %d)", p.RcvWnd))
	}
	if p.DataShards < 0 || p.ParityShards < 0 {
		errs = append(errs, errors.New("transport.kcp.data_shards and parity_shards must be >= 0"))
	} else if (p.DataShards == 0) != (p.ParityShards == 0) {
		errs = append(errs, errors.New("transport.kcp.data_shards and parity_shards must both be 0 (FEC off) or both > 0 (FEC on)"))
	} else if p.DataShards+p.ParityShards > 256 {
		errs = append(errs, fmt.Errorf("transport.kcp FEC total shards (%d) must be <= 256", p.DataShards+p.ParityShards))
	}
	if p.DSCP < 0 || p.DSCP > 63 {
		errs = append(errs, fmt.Errorf("transport.kcp.dscp must be in [0, 63] (got %d)", p.DSCP))
	}
	if p.SmuxBuf < 64*1024 {
		errs = append(errs, fmt.Errorf("transport.kcp.smux_buf must be >= 65536 bytes (got %d)", p.SmuxBuf))
	}
	if p.StreamBuf < 32*1024 {
		errs = append(errs, fmt.Errorf("transport.kcp.stream_buf must be >= 32768 bytes (got %d)", p.StreamBuf))
	}
	return errors.Join(errs...)
}

// Validate checks all configuration fields, invariants, and cross-field dependencies.
func (c *Config) Validate() error {
	var errs []error

	// Role
	if c.Role != RoleKharej && c.Role != RoleIran {
		errs = append(errs, fmt.Errorf("role must be %q or %q (got %q)", RoleKharej, RoleIran, c.Role))
	}

	// Instance slug
	if !instanceSlugRe.MatchString(c.Instance) {
		errs = append(errs, fmt.Errorf("instance %q must match ^[a-z0-9][a-z0-9_-]{0,31}$", c.Instance))
	}

	// Network
	errs = append(errs, c.validateNetwork()...)

	// Firewall
	switch c.Firewall.EffectiveBackend() {
	case FirewallBackendAuto, FirewallBackendEBPF, FirewallBackendNFTables:
	default:
		errs = append(errs, fmt.Errorf("firewall.backend must be %q, %q, or %q (got %q)",
			FirewallBackendAuto, FirewallBackendEBPF, FirewallBackendNFTables, c.Firewall.Backend))
	}

	// Stealth
	errs = append(errs, c.validateStealth()...)

	// Pool
	errs = append(errs, c.validatePool()...)

	// Transport
	if eng := c.Transport.EffectiveEngine(); eng != EngineV2 && eng != EngineLegacyKCP {
		errs = append(errs, fmt.Errorf("transport.engine must be %q or %q (got %q)", EngineV2, EngineLegacyKCP, c.Transport.Engine))
	}
	if _, err := c.Transport.ResolveKCPParams(); err != nil {
		errs = append(errs, err)
	}
	if c.Transport.MaxRateMbps < 0 {
		errs = append(errs, fmt.Errorf("transport.max_rate_mbps must be >= 0 (got %v)", c.Transport.MaxRateMbps))
	}
	if c.Transport.MinSurvivalMbps < 0 {
		errs = append(errs, fmt.Errorf("transport.min_survival_mbps must be >= 0 (got %v)", c.Transport.MinSurvivalMbps))
	}
	if c.Transport.MaxRateMbps > 0 && c.Transport.MinSurvivalMbps > c.Transport.MaxRateMbps {
		errs = append(errs, fmt.Errorf("transport.min_survival_mbps (%v) must be <= transport.max_rate_mbps (%v)",
			c.Transport.MinSurvivalMbps, c.Transport.MaxRateMbps))
	}
	if um := c.Transport.EffectiveUDPMode(); um != UDPModeDatagram && um != UDPModeStream {
		errs = append(errs, fmt.Errorf("transport.udp_mode must be %q or %q (got %q)", UDPModeDatagram, UDPModeStream, c.Transport.UDPMode))
	}

	// Forwards
	errs = append(errs, c.validateForwards()...)

	// AllowedTargets
	errs = append(errs, c.validateAllowedTargets()...)

	// Status
	errs = append(errs, c.validateStatus()...)

	if len(errs) > 0 {
		return fmt.Errorf("irconfig validation failed:\n%w", errors.Join(errs...))
	}
	return nil
}

// Warnings returns non-fatal operational warnings (such as non-loopback private forward addresses
// or non-zero DSCP values that may increase passive DPI distinguishability).
func (c *Config) Warnings() []string {
	var warns []string
	for _, f := range c.Forwards {
		if h, _, err := net.SplitHostPort(f.Listen); err == nil {
			if ip, err := netip.ParseAddr(h); err == nil && !ip.IsLoopback() {
				warns = append(warns, fmt.Sprintf("forward %q listen %q is not loopback; loopback (127.0.0.1 / ::1) is strongly recommended", f.Name, f.Listen))
			}
		}
		if h, _, err := net.SplitHostPort(f.Target); err == nil {
			if ip, err := netip.ParseAddr(h); err == nil && !ip.IsLoopback() {
				warns = append(warns, fmt.Sprintf("forward %q target %q is not loopback; loopback (127.0.0.1 / ::1) is strongly recommended", f.Name, f.Target))
			}
		}
	}
	for i, target := range c.AllowedTargets {
		if h, _, err := net.SplitHostPort(target); err == nil {
			if ip, err := netip.ParseAddr(h); err == nil && !ip.IsLoopback() {
				warns = append(warns, fmt.Sprintf("allowed_targets[%d] %q is not loopback; loopback (127.0.0.1 / ::1) is strongly recommended", i, target))
			}
		}
	}
	if p, err := c.Transport.ResolveKCPParams(); err == nil && p.DSCP != 0 {
		warns = append(warns, fmt.Sprintf("transport.kcp.dscp is %d (non-zero DSCP deviates from standard Linux HTTPS traffic)", p.DSCP))
	}
	return warns
}

func (c *Config) validateNetwork() []error {
	var errs []error
	n := c.Network

	// Interface
	if n.Interface != AutoValue {
		if len(n.Interface) == 0 || len(n.Interface) > MaxLinuxInterfaceLength {
			errs = append(errs, fmt.Errorf("network.interface %q must be %q or 1..%d chars", n.Interface, AutoValue, MaxLinuxInterfaceLength))
		} else if strings.ContainsAny(n.Interface, " \t\r\n/") {
			errs = append(errs, fmt.Errorf("network.interface %q contains invalid characters", n.Interface))
		}
	}

	// Mode
	if n.Mode != ModeDual && n.Mode != ModeIPv6 && n.Mode != ModeIPv4 {
		errs = append(errs, fmt.Errorf("network.mode must be %q, %q, or %q (got %q)", ModeDual, ModeIPv6, ModeIPv4, n.Mode))
	}

	// Local IPs
	if n.LocalIPv4 != "" && n.LocalIPv4 != AutoValue {
		if err := validateIPv4(n.LocalIPv4, "network.local_ipv4"); err != nil {
			errs = append(errs, err)
		}
	}
	if n.LocalIPv6 != "" && n.LocalIPv6 != AutoValue {
		if err := validateIPv6(n.LocalIPv6, "network.local_ipv6"); err != nil {
			errs = append(errs, err)
		}
	}

	// Peer IPs according to mode
	hasPeer4 := strings.TrimSpace(n.PeerIPv4) != ""
	hasPeer6 := strings.TrimSpace(n.PeerIPv6) != ""
	if hasPeer4 {
		if err := validateIPv4(n.PeerIPv4, "network.peer_ipv4"); err != nil {
			errs = append(errs, err)
		}
	}
	if hasPeer6 {
		if err := validateIPv6(n.PeerIPv6, "network.peer_ipv6"); err != nil {
			errs = append(errs, err)
		}
	}

	switch n.Mode {
	case ModeIPv4:
		if !hasPeer4 {
			errs = append(errs, errors.New("network.peer_ipv4 is required when network.mode is \"ipv4\""))
		}
	case ModeIPv6:
		if !hasPeer6 {
			errs = append(errs, errors.New("network.peer_ipv6 is required when network.mode is \"ipv6\""))
		}
	case ModeDual:
		if !hasPeer4 || !hasPeer6 {
			errs = append(errs, errors.New("both network.peer_ipv4 and network.peer_ipv6 are required when network.mode is \"dual\""))
		}
	}

	// Tunnel port (required, never hardcoded)
	if n.TunnelPort == 0 {
		errs = append(errs, errors.New("network.tunnel_port is required and must be in [1, 65535]"))
	}

	// Optional IPv6 rotation CIDR (/64 or smaller, i.e. prefix length 64..128)
	if strings.TrimSpace(n.IPv6RotationCIDR) != "" {
		pfx, err := netip.ParsePrefix(n.IPv6RotationCIDR)
		if err != nil {
			errs = append(errs, fmt.Errorf("network.ipv6_rotation_cidr %q is invalid: %w", n.IPv6RotationCIDR, err))
		} else {
			if !pfx.Addr().Is6() || pfx.Addr().Is4In6() {
				errs = append(errs, fmt.Errorf("network.ipv6_rotation_cidr %q must be an IPv6 prefix", n.IPv6RotationCIDR))
			} else if pfx.Bits() < 64 || pfx.Bits() > 128 {
				errs = append(errs, fmt.Errorf("network.ipv6_rotation_cidr %q must be /64 or smaller (prefix length 64..128)", n.IPv6RotationCIDR))
			} else if pfx.Addr().IsLoopback() || pfx.Addr().IsMulticast() || pfx.Addr().IsLinkLocalUnicast() || pfx.Addr().IsUnspecified() {
				errs = append(errs, fmt.Errorf("network.ipv6_rotation_cidr %q must be a routable unicast IPv6 prefix", n.IPv6RotationCIDR))
			}
		}
	}

	// MTUs
	if n.MTUIPv4 < 576 || n.MTUIPv4 > 1460 {
		errs = append(errs, fmt.Errorf("network.mtu_ipv4 must be in [576, 1460] (got %d)", n.MTUIPv4))
	}
	if n.MTUIPv6 < 1120 || n.MTUIPv6 > 1420 {
		errs = append(errs, fmt.Errorf("network.mtu_ipv6 must be in [1120, 1420] (got %d)", n.MTUIPv6))
	}

	// Failover hysteresis
	if n.Failover.ProbeInterval.Duration < time.Second {
		errs = append(errs, fmt.Errorf("network.failover.probe_interval must be >= 1s (got %s)", n.Failover.ProbeInterval.Duration))
	}
	if n.Failover.DownThreshold < 1 {
		errs = append(errs, fmt.Errorf("network.failover.down_threshold must be >= 1 (got %d)", n.Failover.DownThreshold))
	}
	if n.Failover.RecoverCooldown.Duration < n.Failover.ProbeInterval.Duration {
		errs = append(errs, fmt.Errorf("network.failover.recover_cooldown (%s) must be >= probe_interval (%s)",
			n.Failover.RecoverCooldown.Duration, n.Failover.ProbeInterval.Duration))
	}

	// Multipath striping
	if mpMode := strings.ToLower(strings.TrimSpace(n.Multipath.Mode)); mpMode != "" {
		switch mpMode {
		case MultipathModeOff, MultipathModeAuto, MultipathModeStripe, MultipathModeRedundant:
		default:
			errs = append(errs, fmt.Errorf("network.multipath.mode must be %q, %q, %q, or %q (got %q)",
				MultipathModeOff, MultipathModeAuto, MultipathModeStripe, MultipathModeRedundant, n.Multipath.Mode))
		}
	}
	if n.Multipath.IPv6Stripes != 0 && (n.Multipath.IPv6Stripes < 1 || n.Multipath.IPv6Stripes > MaxIPv6Stripes) {
		errs = append(errs, fmt.Errorf("network.multipath.ipv6_stripes must be in [1, %d] (got %d)", MaxIPv6Stripes, n.Multipath.IPv6Stripes))
	}

	return errs
}

func (c *Config) validateStealth() []error {
	var errs []error
	s := c.Stealth

	switch s.Mode {
	case StealthModeTLS13Real, StealthModeStatelessPSK, StealthModeAuto:
	default:
		errs = append(errs, fmt.Errorf("stealth.mode must be %q, %q, or %q (got %q)",
			StealthModeTLS13Real, StealthModeStatelessPSK, StealthModeAuto, s.Mode))
	}

	switch s.EffectiveCipher() {
	case CipherAuto, CipherAES128GCM, CipherChaCha20Poly1305:
	default:
		errs = append(errs, fmt.Errorf("stealth.cipher must be %q, %q, or %q (got %q)",
			CipherAuto, CipherAES128GCM, CipherChaCha20Poly1305, s.Cipher))
	}

	if s.Mode != StealthModeStatelessPSK || strings.TrimSpace(s.SNI) != "" {
		if err := validateSNI(s.SNI); err != nil {
			errs = append(errs, err)
		}
	}

	switch s.UTLSFingerprint {
	case "chrome", "firefox", "safari", "randomized":
	default:
		errs = append(errs, fmt.Errorf("stealth.utls_fingerprint must be chrome, firefox, safari, or randomized (got %q)", s.UTLSFingerprint))
	}

	if _, err := DecodePSK(s.PSK); err != nil {
		errs = append(errs, fmt.Errorf("stealth.psk: %w", err))
	}

	if s.ReplayWindowSec < 5 || s.ReplayWindowSec > 300 {
		errs = append(errs, fmt.Errorf("stealth.replay_window_sec must be in [5, 300] (got %d)", s.ReplayWindowSec))
	}

	if c.Role == RoleKharej && s.Mode != StealthModeStatelessPSK {
		if strings.TrimSpace(s.CertFile) == "" {
			errs = append(errs, errors.New("stealth.cert_file is required when role is \"kharej\""))
		}
		if strings.TrimSpace(s.KeyFile) == "" {
			errs = append(errs, errors.New("stealth.key_file is required when role is \"kharej\""))
		}
	}

	if strings.TrimSpace(s.FallbackAddr) != "" {
		if err := validateHostPort(s.FallbackAddr, "stealth.fallback_addr"); err != nil {
			errs = append(errs, err)
		}
	}

	padPkts := s.InitialPadPacketsCount()
	if padPkts < 0 || padPkts > 64 {
		errs = append(errs, fmt.Errorf("stealth.initial_pad_packets must be in [0, 64] (got %d)", padPkts))
	}
	if s.PadMinBytes < 0 || s.PadMinBytes > 1024 {
		errs = append(errs, fmt.Errorf("stealth.pad_min_bytes must be in [0, 1024] (got %d)", s.PadMinBytes))
	}
	if s.PadMaxBytes < s.PadMinBytes || s.PadMaxBytes > 1400 {
		errs = append(errs, fmt.Errorf("stealth.pad_max_bytes (%d) must be in [pad_min_bytes(%d), 1400]", s.PadMaxBytes, s.PadMinBytes))
	}

	switch s.EffectiveRecordCoalesce() {
	case RecordCoalesceAuto, RecordCoalesceOff:
	default:
		errs = append(errs, fmt.Errorf("stealth.record_coalesce must be %q or %q (got %q)",
			RecordCoalesceAuto, RecordCoalesceOff, s.RecordCoalesce))
	}
	if s.CoalesceMaxSegments != 0 && (s.CoalesceMaxSegments < 2 || s.CoalesceMaxSegments > 4) {
		errs = append(errs, fmt.Errorf("stealth.coalesce_max_segments must be in [2, 4] (got %d)", s.CoalesceMaxSegments))
	}
	ctrlPad := s.EffectiveControlPadMaxBytes()
	if ctrlPad < 0 || ctrlPad > 256 {
		errs = append(errs, fmt.Errorf("stealth.control_pad_max_bytes must be in [0, 256] (got %d)", ctrlPad))
	}

	// Programmable raw-packet desync engine
	switch s.Desync.EffectiveStrategy() {
	case DesyncStrategyNone, DesyncStrategyAuto, DesyncStrategySplitDisorder, DesyncStrategyTTLPoison, DesyncStrategyCustomFlags:
	default:
		errs = append(errs, fmt.Errorf("stealth.desync.strategy must be %q, %q, %q, %q, or %q (got %q)",
			DesyncStrategyNone, DesyncStrategyAuto, DesyncStrategySplitDisorder, DesyncStrategyTTLPoison, DesyncStrategyCustomFlags, s.Desync.Strategy))
	}
	if s.Desync.PoisonTTL != 0 && (s.Desync.PoisonTTL < MinDesyncPoisonTTL || s.Desync.PoisonTTL > MaxDesyncPoisonTTL) {
		errs = append(errs, fmt.Errorf("stealth.desync.poison_ttl must be in [%d, %d] (got %d)", MinDesyncPoisonTTL, MaxDesyncPoisonTTL, s.Desync.PoisonTTL))
	}
	switch s.Desync.EffectivePoisonMode() {
	case DesyncPoisonModeTTL, DesyncPoisonModeBadSum:
	default:
		errs = append(errs, fmt.Errorf("stealth.desync.poison_mode must be %q or %q (got %q)",
			DesyncPoisonModeTTL, DesyncPoisonModeBadSum, s.Desync.PoisonMode))
	}
	if s.Desync.SplitOffset < 0 || s.Desync.SplitOffset > 1400 {
		errs = append(errs, fmt.Errorf("stealth.desync.split_offset must be in [0, 1400] (got %d)", s.Desync.SplitOffset))
	}
	for i, spec := range s.Desync.FlagSchedule {
		if err := validateDesyncFlagSpec(spec); err != nil {
			errs = append(errs, fmt.Errorf("stealth.desync.flag_schedule[%d] %q: %w", i, spec, err))
		}
	}

	// Idle configuration
	if s.Idle.IdleCloseMin.Duration < 5*time.Second {
		errs = append(errs, fmt.Errorf("stealth.idle.idle_close_min must be >= 5s (got %s)", s.Idle.IdleCloseMin.Duration))
	}
	if s.Idle.IdleCloseMax.Duration < s.Idle.IdleCloseMin.Duration {
		errs = append(errs, fmt.Errorf("stealth.idle.idle_close_max (%s) must be >= idle_close_min (%s)",
			s.Idle.IdleCloseMax.Duration, s.Idle.IdleCloseMin.Duration))
	}
	if s.Idle.KeepaliveMin.Duration < 1*time.Second {
		errs = append(errs, fmt.Errorf("stealth.idle.keepalive_min must be >= 1s (got %s)", s.Idle.KeepaliveMin.Duration))
	}
	if s.Idle.KeepaliveMax.Duration < s.Idle.KeepaliveMin.Duration {
		errs = append(errs, fmt.Errorf("stealth.idle.keepalive_max (%s) must be >= keepalive_min (%s)",
			s.Idle.KeepaliveMax.Duration, s.Idle.KeepaliveMin.Duration))
	}

	return errs
}

func (c *Config) validatePool() []error {
	var errs []error
	p := c.Pool

	if p.Sessions < 1 || p.Sessions > 8 {
		errs = append(errs, fmt.Errorf("pool.sessions must be in [1, 8] (got %d)", p.Sessions))
	}
	if p.RotateMinDuration.Duration < time.Minute {
		errs = append(errs, fmt.Errorf("pool.rotate_min_duration must be >= 1m (got %s)", p.RotateMinDuration.Duration))
	}
	if p.RotateMaxDuration.Duration < p.RotateMinDuration.Duration {
		errs = append(errs, fmt.Errorf("pool.rotate_max_duration (%s) must be >= rotate_min_duration (%s)",
			p.RotateMaxDuration.Duration, p.RotateMinDuration.Duration))
	}
	if p.RotateMaxBytes > 0 && p.RotateMaxBytes < MinRotateMaxBytes {
		errs = append(errs, fmt.Errorf("pool.rotate_max_bytes must be 0 (disabled) or >= %d bytes (got %d)", MinRotateMaxBytes, p.RotateMaxBytes))
	}

	return errs
}

func (c *Config) validateForwards() []error {
	var errs []error
	seenNames := make(map[string]struct{}, len(c.Forwards))
	seenListens := make(map[string]struct{}, len(c.Forwards))

	for i, f := range c.Forwards {
		prefix := fmt.Sprintf("forwards[%d]", i)
		if strings.TrimSpace(f.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.name is required", prefix))
		} else {
			if _, dup := seenNames[f.Name]; dup {
				errs = append(errs, fmt.Errorf("%s.name %q is duplicated", prefix, f.Name))
			}
			seenNames[f.Name] = struct{}{}
		}

		proto := strings.ToLower(strings.TrimSpace(f.Protocol))
		if proto == "" {
			proto = ProtoTCP
		}
		if proto != ProtoTCP && proto != ProtoUDP {
			errs = append(errs, fmt.Errorf("%s.protocol must be %q or %q (got %q)", prefix, ProtoTCP, ProtoUDP, f.Protocol))
		}

		if err := validateBridgeEndpoint(f.Listen, prefix+".listen"); err != nil {
			errs = append(errs, err)
		} else {
			listenKey := proto + ":" + strings.TrimSpace(f.Listen)
			if _, dup := seenListens[listenKey]; dup {
				errs = append(errs, fmt.Errorf("%s.listen %q (%s) is duplicated", prefix, f.Listen, proto))
			}
			seenListens[listenKey] = struct{}{}
		}

		if err := validateBridgeEndpoint(f.Target, prefix+".target"); err != nil {
			errs = append(errs, err)
		}
	}

	return errs
}

func (c *Config) validateAllowedTargets() []error {
	if len(c.AllowedTargets) == 0 {
		return nil
	}
	var errs []error
	seen := make(map[netip.AddrPort]struct{}, len(c.AllowedTargets))
	for i, target := range c.AllowedTargets {
		field := fmt.Sprintf("allowed_targets[%d]", i)
		if err := validateBridgeEndpoint(target, field); err != nil {
			errs = append(errs, err)
			continue
		}
		ap, err := parseCanonicalEndpoint(target)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", field, err))
			continue
		}
		if _, dup := seen[ap]; dup {
			errs = append(errs, fmt.Errorf("%s %q is duplicated", field, target))
		}
		seen[ap] = struct{}{}
	}
	return errs
}

// IsTargetAllowed enforces fail-closed Kharej dial security (AUDIT.md #15):
//   - Only literal IP:port targets are accepted (never hostnames or public IPs).
//   - If allowed_targets is non-empty, the target MUST exactly match one of its entries.
//   - If allowed_targets is empty and forwards is non-empty, the target MUST be a loopback
//     IP (127.0.0.1 or ::1) matching a configured forward target port.
//   - If both allowed_targets and forwards are empty, only loopback targets (127.0.0.1 or ::1)
//     are permitted.
func (c *Config) IsTargetAllowed(target string) bool {
	ap, err := parseCanonicalEndpoint(target)
	if err != nil {
		return false
	}
	addr := ap.Addr()
	if addr.IsUnspecified() || (!addr.IsLoopback() && !addr.IsPrivate()) {
		return false
	}

	if len(c.AllowedTargets) > 0 {
		for _, allowed := range c.AllowedTargets {
			allowedAP, err := parseCanonicalEndpoint(allowed)
			if err == nil && allowedAP == ap {
				return true
			}
		}
		return false
	}

	// When allowed_targets is empty, strictly require loopback (127.0.0.1 or ::1).
	if !addr.IsLoopback() {
		return false
	}

	if len(c.Forwards) > 0 {
		for _, f := range c.Forwards {
			fwdAP, err := parseCanonicalEndpoint(f.Target)
			if err != nil {
				continue
			}
			if fwdAP == ap || (fwdAP.Addr().IsLoopback() && fwdAP.Port() == ap.Port()) {
				return true
			}
		}
		return false
	}

	return true
}

func parseCanonicalEndpoint(s string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return netip.AddrPort{}, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return netip.AddrPort{}, fmt.Errorf("invalid port %q", portStr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Is4In6() {
		return netip.AddrPort{}, fmt.Errorf("invalid literal IP %q", host)
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(p)), nil
}

func (c *Config) validateStatus() []error {
	var errs []error
	if !c.Status.Enabled && strings.TrimSpace(c.Status.Listen) == "" {
		return nil
	}
	if c.Status.Enabled && strings.TrimSpace(c.Status.Listen) == "" {
		return []error{errors.New("status.listen is required when status.enabled is true")}
	}

	host, portStr, err := net.SplitHostPort(c.Status.Listen)
	if err != nil {
		return []error{fmt.Errorf("status.listen %q must be a valid loopback host:port: %w", c.Status.Listen, err)}
	}
	if err := validatePortString(portStr, "status.listen"); err != nil {
		errs = append(errs, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		errs = append(errs, fmt.Errorf("status.listen host %q must be a literal loopback IP (127.0.0.1 or ::1)", host))
	} else if !addr.IsLoopback() || addr.Is4In6() {
		errs = append(errs, fmt.Errorf("status.listen host %q must be a loopback IP (127.0.0.1 or ::1); public and wildcard binds are forbidden", host))
	}
	return errs
}

// DecodePSK decodes a 32-byte pre-shared key from hex (64 hex chars) or base64 (std/raw/URL).
func DecodePSK(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("psk is required")
	}

	// Hex (exactly 64 hex digits -> 32 bytes).
	if len(s) == PSKByteLength*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == PSKByteLength {
			return b, nil
		}
	}

	// Try standard and URL-safe base64 encodings (with and without padding).
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		b, err := enc.DecodeString(s)
		if err == nil && len(b) == PSKByteLength {
			return b, nil
		}
	}

	return nil, fmt.Errorf("must decode to exactly %d bytes via base64 or 64-char hex", PSKByteLength)
}

func validateIPv4(s, field string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !addr.Is4() {
		return fmt.Errorf("%s %q must be a valid IPv4 address", field, s)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("%s %q must not be unspecified or multicast", field, s)
	}
	return nil
}

func validateIPv6(s, field string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return fmt.Errorf("%s %q must be a valid IPv6 address", field, s)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("%s %q must not be unspecified or multicast", field, s)
	}
	return nil
}

func validateSNI(sni string) error {
	s := strings.TrimSpace(sni)
	if s == "" {
		return errors.New("stealth.sni is required")
	}
	if len(s) > 253 {
		return fmt.Errorf("stealth.sni %q exceeds 253 characters", s)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return fmt.Errorf("stealth.sni %q must be a domain name, not an IP address", s)
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return fmt.Errorf("stealth.sni %q must be a valid fully-qualified domain name", s)
	}
	for _, lbl := range labels {
		if !dnsLabelRe.MatchString(lbl) {
			return fmt.Errorf("stealth.sni %q contains invalid DNS label %q", s, lbl)
		}
	}
	return nil
}

func validateHostPort(s, field string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("%s %q must be a valid host:port: %w", field, s, err)
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("%s %q must specify an explicit host", field, s)
	}
	return validatePortString(portStr, field)
}

func validateBridgeEndpoint(s, field string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("%s %q must be a valid host:port: %w", field, s, err)
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("%s %q must specify an explicit IP host (e.g. 127.0.0.1)", field, s)
	}
	if err := validatePortString(portStr, field); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%s host %q must be a literal IP address (loopback 127.0.0.1 or ::1 recommended)", field, host)
	}
	if addr.IsUnspecified() {
		return fmt.Errorf("%s host %q must not be a wildcard address (0.0.0.0 or ::)", field, host)
	}
	if !addr.IsLoopback() && !addr.IsPrivate() {
		return fmt.Errorf("%s host %q must be a loopback (127.0.0.1/::1) or private address, not a public IP", field, host)
	}
	return nil
}

func validatePortString(portStr, field string) error {
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("%s port %q must be an integer in [1, 65535]", field, portStr)
	}
	return nil
}

func validateDesyncFlagSpec(spec string) error {
	raw := strings.ToUpper(strings.TrimSpace(spec))
	if raw == "" {
		return errors.New("empty TCP flag specification")
	}
	var hasACK, hasForbidden bool
	for _, part := range strings.Split(raw, "+") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			return errors.New("empty flag token")
		}
		switch tok {
		case "FIN", "PSH", "URG", "ECE", "CWR", "NS":
		case "ACK":
			hasACK = true
		case "SYN", "RST":
			hasForbidden = true
		default:
			for _, ch := range tok {
				switch ch {
				case 'F', 'P', 'U', 'E', 'C', 'N':
				case 'A':
					hasACK = true
				case 'S', 'R':
					hasForbidden = true
				default:
					return fmt.Errorf("unknown TCP flag %q", string(ch))
				}
			}
		}
	}
	if hasForbidden {
		return errors.New("SYN and RST are forbidden in custom_flags schedule")
	}
	if !hasACK {
		return errors.New("flag specification must include ACK")
	}
	return nil
}
