//go:build linux

package wizard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/pairing"
)

const (
	// DefaultConfigDir is the default directory where instance YAML files are saved.
	DefaultConfigDir = "/etc/paqet-ir"

	systemdTemplatePath = "/etc/systemd/system/paqet-ir@.service"

	// mtuHeaderHeadroom reserves L3/L4 header space (IPv4/IPv6 + TCP + Timestamps options)
	// when computing safe local MTU ceilings during pairing-token import.
	mtuHeaderHeadroom = 80
	minMTUIPv4        = 576
	maxMTUIPv4        = 1460
	minMTUIPv6        = 1120
	maxMTUIPv6        = 1420

	iranForwardFlowHelp = "Iran Xray Outbound -> Iran local listen (127.0.0.1:<local>) -> paqet-ir tunnel -> Kharej target (127.0.0.1:<target>) -> Kharej Xray Inbound"
)

var (
	// ErrAborted is returned when the user cancels setup (Ctrl+C or declining overwrite).
	ErrAborted = errors.New("wizard: setup aborted by user")

	instanceSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	dnsLabelRe     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// ServiceStarter abstracts optional post-setup systemd unit activation and state inspection.
type ServiceStarter interface {
	CanStart() bool
	EnableAndStart(ctx context.Context, instance string) (state string, err error)
}

type liveServiceStarter struct{}

// NewServiceStarter returns the default Linux systemd ServiceStarter implementation.
func NewServiceStarter() ServiceStarter {
	return liveServiceStarter{}
}

func (liveServiceStarter) CanStart() bool {
	if os.Geteuid() != 0 {
		return false
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false
	}
	if _, err := os.Stat(systemdTemplatePath); err != nil {
		return false
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

func (liveServiceStarter) EnableAndStart(ctx context.Context, instance string) (string, error) {
	unit := systemdUnitName(instance)
	cmd := exec.CommandContext(ctx, "systemctl", "enable", "--now", unit)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(errBuf.String())
		if detail == "" {
			detail = strings.TrimSpace(outBuf.String())
		}
		state := querySystemdActiveState(ctx, unit)
		if detail != "" {
			return state, fmt.Errorf("systemctl enable --now %s: %w (%s)", unit, err, detail)
		}
		return state, fmt.Errorf("systemctl enable --now %s: %w", unit, err)
	}
	return querySystemdActiveState(ctx, unit), nil
}

func systemdUnitName(instance string) string {
	return fmt.Sprintf("paqet-ir@%s.service", instance)
}

func querySystemdActiveState(ctx context.Context, unit string) string {
	cmd := exec.CommandContext(ctx, "systemctl", "is-active", unit)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	_ = cmd.Run()
	state := strings.TrimSpace(out.String())
	if state == "" {
		return "unknown"
	}
	if idx := strings.IndexByte(state, '\n'); idx >= 0 {
		state = strings.TrimSpace(state[:idx])
	}
	return state
}

// Options configures an interactive paqet-ir setup wizard run.
type Options struct {
	ConfigDir      string
	In             io.Reader
	Out            io.Writer
	Prober         SystemProber
	ServiceStarter ServiceStarter
	Plain          bool
	NoStart        bool
}

// Result captures the generated configuration, saved YAML path, optional pairing token,
// and post-setup service activation state.
type Result struct {
	Config         *irconfig.Config
	ConfigPath     string
	PairingToken   string
	ServiceStarted bool
	ServiceState   string
}

type choiceOption struct {
	Value string
	Label string
	Desc  string
}

var (
	roleOptions = []choiceOption{
		{Value: irconfig.RoleKharej, Label: "kharej", Desc: "Foreign exit server (listens for tunnel, dials local Xray/3x-ui loopback)"},
		{Value: irconfig.RoleIran, Label: "iran", Desc: "Domestic relay server (connects to Kharej, exposes local loopback forwards)"},
	}
	netModeOptions = []choiceOption{
		{Value: irconfig.ModeDual, Label: "dual", Desc: "IPv6 + IPv4 dual-stack with automatic failover (and optional bonding)"},
		{Value: irconfig.ModeIPv6, Label: "ipv6", Desc: "IPv6-only tunnel transport"},
		{Value: irconfig.ModeIPv4, Label: "ipv4", Desc: "IPv4-only tunnel transport"},
	}
	stealthModeOptions = []choiceOption{
		{Value: irconfig.StealthModeAuto, Label: "auto", Desc: "Real TLS 1.3 handshake with automatic zero-SYN stateless PSK fallback (Recommended)"},
		{Value: irconfig.StealthModeTLS13Real, Label: "tls13_real", Desc: "Real Shadow TCP + uTLS 1.3 handshake with valid certificate & decoy fallback"},
		{Value: irconfig.StealthModeStatelessPSK, Label: "stateless_psk", Desc: "Zero-SYN X25519 PFS 0-RTT PSK survival mode (no TLS cert or SNI needed)"},
	}
	profileOptions = []choiceOption{
		{Value: irconfig.ProfileBalanced, Label: "balanced", Desc: "Daily multi-user default; smooth pacing, low overhead, no FEC (Recommended)"},
		{Value: irconfig.ProfileEco, Label: "eco", Desc: "Metered VPS traffic; conservative 40ms tick, compact windows, minimal overhead"},
		{Value: irconfig.ProfileGaming, Label: "gaming", Desc: "Lowest p99 jitter; 10ms tick with 4:1 Reed-Solomon FEC"},
		{Value: irconfig.ProfileThroughput, Label: "throughput", Desc: "Maximum sustained bulk speed on high-BDP routes; large windows, no FEC"},
		{Value: irconfig.ProfileRescue, Label: "rescue", Desc: "Heavy packet loss / severe throttling; aggressive 10:3 FEC, locked safe MTU"},
		{Value: irconfig.ProfileCustom, Label: "custom", Desc: "Balanced baseline intended for manual YAML transport.kcp overrides"},
	}
	utlsOptions = []choiceOption{
		{Value: "chrome", Label: "chrome", Desc: "Chrome desktop TLS 1.3 ClientHello fingerprint (Recommended)"},
		{Value: "firefox", Label: "firefox", Desc: "Firefox desktop TLS 1.3 ClientHello fingerprint"},
		{Value: "safari", Label: "safari", Desc: "Safari TLS 1.3 ClientHello fingerprint"},
		{Value: "randomized", Label: "randomized", Desc: "Randomized browser TLS extension order per handshake"},
	}
	protoOptions = []choiceOption{
		{Value: irconfig.ProtoTCP, Label: "tcp", Desc: "TCP stream forward (VLESS / VMess / Trojan / HTTP proxy)"},
		{Value: irconfig.ProtoUDP, Label: "udp", Desc: "UDP datagram forward (DNS / QUIC / WireGuard / gaming)"},
	}
	engineOptions = []choiceOption{
		{Value: irconfig.EngineV2, Label: "v2", Desc: "Native v2 irproto engine with BBRv2 pacing, SACK, and Multi-Path (Recommended)"},
		{Value: irconfig.EngineLegacyKCP, Label: "legacy_kcp", Desc: "Classic KCP + smux engine for backward compatibility with v1 peers"},
	}
	multipathModeOptions = []choiceOption{
		{Value: irconfig.MultipathModeOff, Label: "off", Desc: "Single active path (with automatic dual-stack failover)"},
		{Value: irconfig.MultipathModeAuto, Label: "auto", Desc: "Adaptive multi-path scheduling across available paths"},
		{Value: irconfig.MultipathModeStripe, Label: "stripe", Desc: "Active-active packet striping for aggregate bandwidth"},
		{Value: irconfig.MultipathModeRedundant, Label: "redundant", Desc: "Duplicate packets across paths for ultra-low loss resilience"},
	}
	cipherOptions = []choiceOption{
		{Value: irconfig.CipherAuto, Label: "auto", Desc: "Auto-select AES-128-GCM (with AES-NI) or ChaCha20-Poly1305 (Recommended)"},
		{Value: irconfig.CipherAES128GCM, Label: "aes128gcm", Desc: "Force AES-128-GCM hardware-accelerated AEAD"},
		{Value: irconfig.CipherChaCha20Poly1305, Label: "chacha20poly1305", Desc: "Force ChaCha20-Poly1305 software-friendly AEAD"},
	}
	firewallBackendOptions = []choiceOption{
		{Value: irconfig.FirewallBackendAuto, Label: "auto", Desc: "Prefer pure-Go eBPF TCX egress guard with automatic nftables fallback (Recommended)"},
		{Value: irconfig.FirewallBackendEBPF, Label: "ebpf", Desc: "Require eBPF TCX egress RST guard (Linux kernel >= 6.6)"},
		{Value: irconfig.FirewallBackendNFTables, Label: "nftables", Desc: "Use isolated nftables/iptables TCP RST suppression table only"},
	}
	desyncStrategyOptions = []choiceOption{
		{Value: irconfig.DesyncStrategyNone, Label: "none", Desc: "Disabled; standard uTLS 1.3 handshake (Recommended default)"},
		{Value: irconfig.DesyncStrategyAuto, Label: "auto", Desc: "Auto-Puncher: automatically probes and activates working DPI bypass"},
		{Value: irconfig.DesyncStrategySplitDisorder, Label: "split_disorder", Desc: "Split and send ClientHello segments out of order across SNI boundary"},
		{Value: irconfig.DesyncStrategyTTLPoison, Label: "ttl_poison", Desc: "Inject decoy segment (low TTL or bad checksum) to desync stateful DPI"},
	}
	desyncPoisonModeOptions = []choiceOption{
		{Value: irconfig.DesyncPoisonModeTTL, Label: "ttl", Desc: "Low IP TTL / HopLimit decoy expiring at DPI before reaching Kharej"},
		{Value: irconfig.DesyncPoisonModeBadSum, Label: "badsum", Desc: "Corrupted TCP checksum decoy silently dropped by Kharej kernel stack"},
	}
)

// isInteractiveTTY reports whether in and out are both interactive terminal file
// descriptors and TERM is not "dumb".
func isInteractiveTTY(in io.Reader, out io.Writer) bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	inFD, okIn := in.(interface{ Fd() uintptr })
	outFD, okOut := out.(interface{ Fd() uintptr })
	if !okIn || !okOut {
		return false
	}
	return term.IsTerminal(int(inFD.Fd())) && term.IsTerminal(int(outFD.Fd()))
}

// Run executes the interactive zero-hardcode setup wizard for either Kharej or Iran.
// On interactive TTYs (unless opts.Plain is true), it launches the Bubble Tea TUI wizard;
// otherwise it runs the numbered text fallback wizard.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	configDir := strings.TrimSpace(opts.ConfigDir)
	if configDir == "" {
		configDir = DefaultConfigDir
	}
	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	prober := opts.Prober
	if prober == nil {
		prober = NewSystemProber()
	}
	starter := opts.ServiceStarter
	if starter == nil {
		starter = NewServiceStarter()
	}

	s := &session{
		ctx:       ctx,
		configDir: configDir,
		in:        in,
		reader:    bufio.NewReader(in),
		out:       out,
		prober:    prober,
		starter:   starter,
		noStart:   opts.NoStart,
	}

	if !opts.Plain && isInteractiveTTY(in, out) {
		return s.runTUI()
	}
	return s.runPlain()
}

type session struct {
	ctx       context.Context
	configDir string
	in        io.Reader
	reader    *bufio.Reader
	out       io.Writer
	prober    SystemProber
	starter   ServiceStarter
	noStart   bool

	snap        netdisc.LinkSnapshot
	hasSnap     bool
	snapErr     error
	occupied    []OccupiedPort
	occupiedErr error
	certs       []DiscoveredCert
	certsLoaded bool
	certsErr    error
}

type wizardState struct {
	role       string
	instance   string
	mode       string
	preferIPv6 bool

	localV4 string
	localV6 string
	peerV4  string
	peerV6  string

	tunnelPort uint16

	stealthMode     string
	sni             string
	certFile        string
	keyFile         string
	fallbackAddr    string
	psk             string
	utlsFingerprint string
	zeroChatter     bool
	cipher          string

	desyncStrategy   string
	desyncPoisonMode string
	desyncPoisonTTL  int

	engine  string
	profile string

	multipathMode          string
	multipathBondDualStack bool
	multipathIPv6Stripes   int

	firewallBackend string

	importedToken    bool
	ipv6RotationCIDR string
	mtuV4            int
	mtuV6            int
	mtuClampNotes    []string

	poolSessions int
	rotateMin    time.Duration
	rotateMax    time.Duration

	forwards       []irconfig.ForwardConfig
	allowedTargets []string

	statusEnabled bool
	statusListen  string

	configureAdvanced bool
}

func newWizardState() wizardState {
	return wizardState{
		preferIPv6:       true,
		stealthMode:      irconfig.StealthModeAuto,
		utlsFingerprint:  "chrome",
		zeroChatter:      true,
		cipher:           irconfig.CipherAuto,
		desyncStrategy:   irconfig.DesyncStrategyNone,
		desyncPoisonMode: irconfig.DesyncPoisonModeTTL,
		desyncPoisonTTL:  irconfig.DefaultDesyncPoisonTTL,
		engine:           irconfig.EngineV2,
		profile:          irconfig.ProfileBalanced,
		multipathMode:    irconfig.MultipathModeOff,
		firewallBackend:  irconfig.FirewallBackendAuto,
		mtuV4:            irconfig.DefaultMTUIPv4,
		mtuV6:            irconfig.DefaultMTUIPv6,
		poolSessions:     irconfig.DefaultPoolSessions,
		rotateMin:        irconfig.DefaultRotateMinDur,
		rotateMax:        irconfig.DefaultRotateMaxDur,
	}
}

func (st *wizardState) applyImportedToken(tok pairing.Token, snap netdisc.LinkSnapshot, hasSnap bool) {
	st.importedToken = true
	st.instance = tok.Instance
	st.mode = tok.Mode
	st.preferIPv6 = tok.PreferIPv6
	st.peerV4 = tok.PeerIPv4
	st.peerV6 = tok.PeerIPv6
	st.tunnelPort = tok.TunnelPort
	st.stealthMode = tok.EffectiveStealthMode()
	st.cipher = tok.EffectiveCipher()
	st.sni = tok.SNI
	st.psk = tok.PSK
	st.profile = tok.Profile
	st.engine = tok.EffectiveEngine()
	st.multipathMode = tok.EffectiveMultipathMode()
	st.multipathBondDualStack = tok.Mode == irconfig.ModeDual
	st.utlsFingerprint = tok.UTLSFingerprint
	st.zeroChatter = tok.ZeroChatter

	mtuV4, mtuV6, notes := clampImportedMTUs(tok.MTUIPv4, tok.MTUIPv6, snap, hasSnap)
	st.mtuV4 = mtuV4
	st.mtuV6 = mtuV6
	st.mtuClampNotes = notes
}

func (st *wizardState) buildConfig() (*irconfig.Config, error) {
	engine := st.engine
	if engine == "" {
		engine = irconfig.EngineV2
	}
	fwBackend := st.firewallBackend
	if fwBackend == "" {
		fwBackend = irconfig.FirewallBackendAuto
	}
	cipher := st.cipher
	if cipher == "" {
		cipher = irconfig.CipherAuto
	}
	profile := st.profile
	if profile == "" {
		profile = irconfig.ProfileBalanced
	}

	var statusCfg irconfig.StatusConfig
	if st.statusEnabled {
		statusCfg = irconfig.StatusConfig{
			Enabled: true,
			Listen:  st.statusListen,
		}
	}

	switch st.role {
	case irconfig.RoleKharej:
		psk := st.psk
		if strings.TrimSpace(psk) == "" {
			var err error
			psk, err = generatePSK()
			if err != nil {
				return nil, fmt.Errorf("wizard: generate psk: %w", err)
			}
			st.psk = psk
		}

		var mpCfg irconfig.MultipathConfig
		if st.multipathMode != "" && st.multipathMode != irconfig.MultipathModeOff {
			mpCfg.Enabled = true
			mpCfg.Mode = st.multipathMode
			if st.mode == irconfig.ModeDual {
				mpCfg.BondDualStack = true
			}
		}

		var sni, certFile, keyFile, fallbackAddr string
		if st.stealthMode != irconfig.StealthModeStatelessPSK {
			sni = st.sni
			certFile = st.certFile
			keyFile = st.keyFile
			fallbackAddr = st.fallbackAddr
		}

		peerV4, peerV6 := st.peerV4, st.peerV6
		if st.mode == irconfig.ModeIPv4 {
			peerV6 = ""
		} else if st.mode == irconfig.ModeIPv6 {
			peerV4 = ""
		}

		cfg := &irconfig.Config{
			Role:     irconfig.RoleKharej,
			Instance: st.instance,
			Network: irconfig.NetworkConfig{
				Interface:  irconfig.AutoValue,
				Mode:       st.mode,
				PreferIPv6: irconfig.BoolPtr(st.preferIPv6),
				LocalIPv4:  irconfig.AutoValue,
				LocalIPv6:  irconfig.AutoValue,
				PeerIPv4:   peerV4,
				PeerIPv6:   peerV6,
				TunnelPort: st.tunnelPort,
				MTUIPv4:    irconfig.DefaultMTUIPv4,
				MTUIPv6:    irconfig.DefaultMTUIPv6,
				Multipath:  mpCfg,
			},
			Firewall: irconfig.FirewallConfig{
				Backend: fwBackend,
			},
			Stealth: irconfig.StealthConfig{
				Mode:         st.stealthMode,
				Cipher:       cipher,
				SNI:          sni,
				PSK:          psk,
				CertFile:     certFile,
				KeyFile:      keyFile,
				FallbackAddr: fallbackAddr,
			},
			Transport: irconfig.TransportConfig{
				Engine:  engine,
				Profile: profile,
			},
			AllowedTargets: st.allowedTargets,
			Status:         statusCfg,
		}
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("wizard: generated config failed validation: %w", err)
		}
		return cfg, nil

	case irconfig.RoleIran:
		var mpCfg irconfig.MultipathConfig
		if st.multipathMode != "" && st.multipathMode != irconfig.MultipathModeOff {
			mpCfg.Enabled = true
			mpCfg.Mode = st.multipathMode
			if st.mode == irconfig.ModeDual {
				mpCfg.BondDualStack = st.multipathBondDualStack
			}
			if st.ipv6RotationCIDR != "" {
				stripes := st.multipathIPv6Stripes
				if stripes <= 0 {
					stripes = 2
				}
				mpCfg.IPv6Stripes = stripes
			}
		}

		var desyncCfg irconfig.DesyncConfig
		if st.desyncStrategy != "" && st.desyncStrategy != irconfig.DesyncStrategyNone {
			desyncCfg.Strategy = st.desyncStrategy
			if st.desyncStrategy == irconfig.DesyncStrategyTTLPoison {
				desyncCfg.PoisonMode = st.desyncPoisonMode
				desyncCfg.PoisonTTL = st.desyncPoisonTTL
			}
		}

		sni := st.sni
		if st.stealthMode == irconfig.StealthModeStatelessPSK {
			sni = ""
		}

		peerV4, peerV6 := st.peerV4, st.peerV6
		if st.mode == irconfig.ModeIPv4 {
			peerV6 = ""
		} else if st.mode == irconfig.ModeIPv6 {
			peerV4 = ""
		}

		rotCIDR := st.ipv6RotationCIDR
		if st.mode == irconfig.ModeIPv4 {
			rotCIDR = ""
		}

		sessions := st.poolSessions
		if sessions <= 0 {
			sessions = irconfig.DefaultPoolSessions
		}
		rotMin := st.rotateMin
		if rotMin <= 0 {
			rotMin = irconfig.DefaultRotateMinDur
		}
		rotMax := st.rotateMax
		if rotMax < rotMin {
			rotMax = rotMin
		}

		fwds := make([]irconfig.ForwardConfig, len(st.forwards))
		copy(fwds, st.forwards)

		cfg := &irconfig.Config{
			Role:     irconfig.RoleIran,
			Instance: st.instance,
			Network: irconfig.NetworkConfig{
				Interface:        irconfig.AutoValue,
				Mode:             st.mode,
				PreferIPv6:       irconfig.BoolPtr(st.preferIPv6),
				LocalIPv4:        irconfig.AutoValue,
				LocalIPv6:        irconfig.AutoValue,
				PeerIPv4:         peerV4,
				PeerIPv6:         peerV6,
				TunnelPort:       st.tunnelPort,
				IPv6RotationCIDR: rotCIDR,
				MTUIPv4:          st.mtuV4,
				MTUIPv6:          st.mtuV6,
				Multipath:        mpCfg,
			},
			Firewall: irconfig.FirewallConfig{
				Backend: fwBackend,
			},
			Stealth: irconfig.StealthConfig{
				Mode:            st.stealthMode,
				Cipher:          cipher,
				SNI:             sni,
				UTLSFingerprint: st.utlsFingerprint,
				PSK:             st.psk,
				Desync:          desyncCfg,
				Idle: irconfig.IdleConfig{
					ZeroChatter: irconfig.BoolPtr(st.zeroChatter),
				},
			},
			Pool: irconfig.PoolConfig{
				Sessions:          sessions,
				RotateMinDuration: irconfig.D(rotMin),
				RotateMaxDuration: irconfig.D(rotMax),
			},
			Transport: irconfig.TransportConfig{
				Engine:  engine,
				Profile: profile,
			},
			Forwards: fwds,
			Status:   statusCfg,
		}
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("wizard: generated config failed validation: %w", err)
		}
		return cfg, nil

	default:
		return nil, fmt.Errorf("wizard: unsupported role %q", st.role)
	}
}

func (s *session) probeHost() {
	snap, err := s.prober.DiscoverNetwork(s.ctx)
	if err != nil {
		s.snapErr = err
	} else {
		s.snap = snap
		s.hasSnap = true
	}

	occupied, err := s.prober.ScanOccupiedPorts(s.ctx)
	if err != nil {
		s.occupiedErr = err
	} else {
		s.occupied = occupied
	}
}

func (s *session) loadCaddyCerts() ([]DiscoveredCert, error) {
	if !s.certsLoaded {
		s.certs, s.certsErr = s.prober.DiscoverCaddyCerts(s.ctx)
		s.certsLoaded = true
	}
	return s.certs, s.certsErr
}

func (s *session) runPlain() (*Result, error) {
	s.printf("paqet-ir Interactive Setup Wizard\n")
	s.printf("=================================\n")

	s.probeHost()
	if s.snapErr != nil {
		s.printf("Warning: automatic network discovery failed (%v); continuing with manual/auto inputs.\n", s.snapErr)
	} else {
		s.printNetworkSummary(s.snap)
	}
	if s.occupiedErr != nil {
		s.printf("Warning: occupied port scan failed (%v); live port conflict checks disabled.\n", s.occupiedErr)
	} else {
		s.printf("Detected %d occupied local TCP/UDP listening sockets.\n", len(s.occupied))
	}

	role, err := s.promptChoice(
		"Select node role",
		"Choose which end of the tunnel you are setting up on this server.",
		"",
		roleOptions,
	)
	if err != nil {
		return nil, err
	}

	switch role {
	case irconfig.RoleKharej:
		return s.runKharejPlain()
	case irconfig.RoleIran:
		return s.runIranPlain()
	default:
		return nil, fmt.Errorf("wizard: unsupported role %q", role)
	}
}

func (s *session) printNetworkSummary(snap netdisc.LinkSnapshot) {
	s.printf("Detected host network topology:\n")
	if snap.IPv4 != nil {
		prefixStr := ""
		if snap.IPv4.PrefixLen > 0 {
			prefixStr = fmt.Sprintf("/%d", snap.IPv4.PrefixLen)
		}
		s.printf("  IPv4: %s%s on %s (gw %s, MTU %d)\n",
			snap.IPv4.LocalIP, prefixStr, snap.IPv4.InterfaceName, snap.IPv4.GatewayIP, snap.IPv4.MTU)
	} else {
		s.printf("  IPv4: not detected\n")
	}

	if snap.IPv6 != nil {
		prefixStr := ""
		if snap.IPv6.PrefixLen > 0 {
			prefixStr = fmt.Sprintf("/%d", snap.IPv6.PrefixLen)
		}
		routeMTUStr := ""
		if snap.IPv6.RouteMTU > 0 {
			routeMTUStr = fmt.Sprintf(", route MTU %d", snap.IPv6.RouteMTU)
		}
		s.printf("  IPv6: %s%s on %s (gw %s, MTU %d%s)\n",
			snap.IPv6.LocalIP, prefixStr, snap.IPv6.InterfaceName, snap.IPv6.GatewayIP, snap.IPv6.MTU, routeMTUStr)

		if snap.IPv6.RouteMTU > 0 && snap.IPv6.MTU > 0 && snap.IPv6.RouteMTU > snap.IPv6.MTU {
			s.printf("  Note: IPv6 route MTU (%d) exceeds NIC MTU (%d); keeping mtu_ipv6=%d avoids PMTU blackholing.\n",
				snap.IPv6.RouteMTU, snap.IPv6.MTU, irconfig.DefaultMTUIPv6)
		}
		if snap.IPv6.SupportsIPv6Rotation() {
			if pfx, ok := snap.IPv6.LocalPrefix(); ok {
				s.printf("  IPv6 source rotation: supported (%s)\n", pfx)
			}
		} else if snap.IPv6.PrefixLen > 0 {
			s.printf("  IPv6 source rotation: unavailable (host address is /%d, not a routed /64)\n", snap.IPv6.PrefixLen)
		}
	} else {
		s.printf("  IPv6: not detected\n")
	}

	if snap.IPv4 != nil && snap.IPv6 != nil && snap.IPv4.InterfaceName != snap.IPv6.InterfaceName {
		s.printf("  Split-NIC detected: IPv4 on %s, IPv6 on %s (network.interface remains %q)\n",
			snap.IPv4.InterfaceName, snap.IPv6.InterfaceName, irconfig.AutoValue)
	}
}

func detectedModeDefault(snap netdisc.LinkSnapshot, hasSnap bool) string {
	if !hasSnap {
		return ""
	}
	switch {
	case snap.IPv4 != nil && snap.IPv6 != nil:
		return irconfig.ModeDual
	case snap.IPv6 != nil:
		return irconfig.ModeIPv6
	case snap.IPv4 != nil:
		return irconfig.ModeIPv4
	default:
		return ""
	}
}

func (s *session) runKharejPlain() (*Result, error) {
	st := newWizardState()
	st.role = irconfig.RoleKharej

	var err error
	st.instance, err = s.promptInstance()
	if err != nil {
		return nil, err
	}

	st.mode, err = s.promptChoice(
		"Network mode",
		"Select which IP families carry tunnel traffic between Iran and Kharej.",
		detectedModeDefault(s.snap, s.hasSnap),
		netModeOptions,
	)
	if err != nil {
		return nil, err
	}

	if st.mode == irconfig.ModeDual {
		st.preferIPv6, err = s.promptBool(
			"Prefer IPv6 over IPv4?",
			"Uses IPv6 as the primary transport path and fails over to IPv4 automatically.",
			true,
		)
		if err != nil {
			return nil, err
		}
	} else if st.mode == irconfig.ModeIPv4 {
		st.preferIPv6 = false
	} else {
		st.preferIPv6 = true
	}

	// Determine Kharej's reachable IPv4/IPv6 for the pairing token (auto-detected if available).
	if st.mode == irconfig.ModeDual || st.mode == irconfig.ModeIPv4 {
		if s.hasSnap && s.snap.IPv4 != nil && s.snap.IPv4.LocalIP.IsValid() {
			st.localV4 = s.snap.IPv4.LocalIP.String()
		} else {
			st.localV4, err = s.promptIPv4(
				"Kharej public IPv4 address (for pairing token)",
				"Reachable public IPv4 of this Kharej host; embedded in the pairing token for Iran.",
			)
			if err != nil {
				return nil, err
			}
		}
	}
	if st.mode == irconfig.ModeDual || st.mode == irconfig.ModeIPv6 {
		if s.hasSnap && s.snap.IPv6 != nil && s.snap.IPv6.LocalIP.IsValid() {
			st.localV6 = s.snap.IPv6.LocalIP.String()
		} else {
			st.localV6, err = s.promptIPv6(
				"Kharej public IPv6 address (for pairing token)",
				"Reachable public IPv6 of this Kharej host; embedded in the pairing token for Iran.",
			)
			if err != nil {
				return nil, err
			}
		}
	}

	st.tunnelPort, err = s.promptKharejTunnelPort()
	if err != nil {
		return nil, err
	}

	st.stealthMode, err = s.promptChoice(
		"Stealth wire mode",
		"Controls how the tunnel handshake camouflages itself against DPI and active probes.",
		irconfig.StealthModeAuto,
		stealthModeOptions,
	)
	if err != nil {
		return nil, err
	}

	if st.stealthMode != irconfig.StealthModeStatelessPSK {
		st.sni, st.certFile, st.keyFile, err = s.promptKharejTLS()
		if err != nil {
			return nil, err
		}

		st.fallbackAddr, err = s.promptOptionalHostPort(
			"Optional decoy fallback address (host:port or bare port, empty for built-in TLS 404)",
			"Unauthenticated/active-probe TLS connections are transparently proxied here (e.g. 127.0.0.1:443 or bare port 443 -> 127.0.0.1:443). Leave empty for built-in TLS 404.",
		)
		if err != nil {
			return nil, err
		}
	}

	st.allowedTargets, err = s.promptAllowedTargets()
	if err != nil {
		return nil, err
	}

	st.profile, err = s.promptProfile(irconfig.ProfileBalanced)
	if err != nil {
		return nil, err
	}

	if st.mode == irconfig.ModeDual || st.mode == irconfig.ModeIPv4 {
		st.peerV4, err = s.promptIPv4(
			"Iran peer IPv4 address (required for BPF & firewall scoping)",
			"Public IPv4 of your Iran relay node; strictly scopes BPF capture and RST suppression.",
		)
		if err != nil {
			return nil, err
		}
	}
	if st.mode == irconfig.ModeDual || st.mode == irconfig.ModeIPv6 {
		st.peerV6, err = s.promptIPv6(
			"Iran peer IPv6 address (required for BPF & firewall scoping)",
			"Public IPv6 of your Iran relay node; strictly scopes BPF capture and RST suppression.",
		)
		if err != nil {
			return nil, err
		}
	}

	statusCfg, err := s.promptStatusConfig(st.tunnelPort, nil)
	if err != nil {
		return nil, err
	}
	st.statusEnabled = statusCfg.Enabled
	st.statusListen = statusCfg.Listen

	st.configureAdvanced, err = s.promptBool(
		"Configure advanced v2 options (Multi-Path, Anti-DPI Desync, Engine, Cipher, Firewall)?",
		"Guided defaults use optimal v2 settings (engine=v2, cipher=auto, firewall=auto, multipath=off).",
		false,
	)
	if err != nil {
		return nil, err
	}

	if st.configureAdvanced {
		st.engine, err = s.promptChoice(
			"Transport engine",
			"Both Kharej and Iran must use the same transport engine (v2 recommended).",
			irconfig.EngineV2,
			engineOptions,
		)
		if err != nil {
			return nil, err
		}

		st.multipathMode, err = s.promptChoice(
			"Multi-Path scheduling mode",
			"Controls Active-Active Multi-Path striping or redundancy; propagated in the pairing token.",
			irconfig.MultipathModeOff,
			multipathModeOptions,
		)
		if err != nil {
			return nil, err
		}

		st.cipher, err = s.promptChoice(
			"Stealth AEAD cipher",
			"Encryption cipher for tunnel records; propagated in the pairing token.",
			irconfig.CipherAuto,
			cipherOptions,
		)
		if err != nil {
			return nil, err
		}

		st.firewallBackend, err = s.promptChoice(
			"Firewall TCP RST-guard backend",
			"Suppresses kernel TCP RST packets on raw shadow sockets (auto prefers eBPF TCX, falls back to nftables).",
			irconfig.FirewallBackendAuto,
			firewallBackendOptions,
		)
		if err != nil {
			return nil, err
		}
	}

	if err := s.confirmOverwriteIfExists(st.instance); err != nil {
		return nil, err
	}

	return s.finalizeSetup(&st)
}

func (s *session) runIranPlain() (*Result, error) {
	st := newWizardState()
	st.role = irconfig.RoleIran

	// Offer pairing token import or manual configuration.
	tok, imported, err := s.promptPairingTokenImport()
	if err != nil {
		return nil, err
	}
	if imported {
		st.applyImportedToken(tok, s.snap, s.hasSnap)
		s.printf("Imported Kharej pairing token: instance=%s mode=%s stealth=%s engine=%s multipath=%s cipher=%s port=%d sni=%s profile=%s\n",
			tok.Instance, tok.Mode, st.stealthMode, st.engine, st.multipathMode, st.cipher, tok.TunnelPort, tok.SNI, tok.Profile)
		for _, note := range st.mtuClampNotes {
			s.printf("Note: %s\n", note)
		}
	} else {
		st.instance, err = s.promptInstance()
		if err != nil {
			return nil, err
		}
		st.mode, err = s.promptChoice(
			"Network mode",
			"Must match your Kharej server's network mode.",
			detectedModeDefault(s.snap, s.hasSnap),
			netModeOptions,
		)
		if err != nil {
			return nil, err
		}
		if st.mode == irconfig.ModeDual {
			st.preferIPv6, err = s.promptBool(
				"Prefer IPv6 over IPv4?",
				"Uses IPv6 as primary path with automatic failover to IPv4.",
				true,
			)
			if err != nil {
				return nil, err
			}
		} else if st.mode == irconfig.ModeIPv4 {
			st.preferIPv6 = false
		} else {
			st.preferIPv6 = true
		}
		if st.mode == irconfig.ModeDual || st.mode == irconfig.ModeIPv4 {
			st.peerV4, err = s.promptIPv4(
				"Kharej peer IPv4 address",
				"Public IPv4 of your Kharej exit server.",
			)
			if err != nil {
				return nil, err
			}
		}
		if st.mode == irconfig.ModeDual || st.mode == irconfig.ModeIPv6 {
			st.peerV6, err = s.promptIPv6(
				"Kharej peer IPv6 address",
				"Public IPv6 of your Kharej exit server.",
			)
			if err != nil {
				return nil, err
			}
		}
		st.tunnelPort, err = s.promptPortNoCollision(
			"Kharej tunnel TCP port (1-65535, no default)",
			"Remote TCP port Kharej listens on for paqet-ir tunnel connections.",
		)
		if err != nil {
			return nil, err
		}
		st.stealthMode, err = s.promptChoice(
			"Stealth wire mode",
			"Must match your Kharej server's stealth.mode (stateless_psk skips SNI/TLS handshake).",
			irconfig.StealthModeAuto,
			stealthModeOptions,
		)
		if err != nil {
			return nil, err
		}
		if st.stealthMode != irconfig.StealthModeStatelessPSK {
			st.sni, err = s.promptSNI()
			if err != nil {
				return nil, err
			}
		}
		st.psk, err = s.promptPSK()
		if err != nil {
			return nil, err
		}
		if st.stealthMode != irconfig.StealthModeStatelessPSK {
			st.utlsFingerprint, err = s.promptChoice(
				"uTLS fingerprint",
				"Browser TLS 1.3 ClientHello fingerprint impersonated during tunnel handshake.",
				"chrome",
				utlsOptions,
			)
			if err != nil {
				return nil, err
			}
		}
		st.zeroChatter, err = s.promptBool(
			"Enable zero-idle-chatter mode?",
			"Closes idle tunnel sockets cleanly so no periodic keepalive beacons leak during silence.",
			true,
		)
		if err != nil {
			return nil, err
		}
	}

	// IPv6 /64 source rotation auto-detection:
	// Explicitly skip/disable when local IPv6 is /128 (e.g. a single-host /128 VPS); offer detected prefix when /64 or broader.
	if st.mode == irconfig.ModeDual || st.mode == irconfig.ModeIPv6 {
		if s.hasSnap && s.snap.IPv6 != nil && s.snap.IPv6.SupportsIPv6Rotation() {
			pfx, _ := s.snap.IPv6.LocalPrefix()
			st.ipv6RotationCIDR, err = s.promptIPv6RotationCIDR(pfx.String())
			if err != nil {
				return nil, err
			}
		} else {
			if s.hasSnap && s.snap.IPv6 != nil && s.snap.IPv6.PrefixLen > 0 {
				s.printf("IPv6 source rotation disabled: detected local IPv6 is /%d (single-host assignment, not a routed /64 prefix).\n",
					s.snap.IPv6.PrefixLen)
			} else {
				s.printf("IPv6 source rotation disabled: no routed IPv6 /64 prefix detected.\n")
			}
		}
	}

	st.profile, err = s.promptProfile(st.profile)
	if err != nil {
		return nil, err
	}

	forwards, usedTCPListens, err := s.promptForwards()
	if err != nil {
		return nil, err
	}
	st.forwards = forwards

	statusCfg, err := s.promptStatusConfig(0, usedTCPListens)
	if err != nil {
		return nil, err
	}
	st.statusEnabled = statusCfg.Enabled
	st.statusListen = statusCfg.Listen

	st.configureAdvanced, err = s.promptBool(
		"Configure advanced v2 options (Multi-Path, Anti-DPI Desync, Engine, Cipher, Firewall)?",
		"Guided defaults use optimal v2 settings (engine="+st.engine+", pool=2 sessions, desync=none, firewall=auto).",
		false,
	)
	if err != nil {
		return nil, err
	}

	if st.configureAdvanced {
		st.desyncStrategy, err = s.promptChoice(
			"Anti-DPI desync strategy",
			"Raw-packet ClientHello manipulation to evade stateful SNI/TLS DPI middleboxes.",
			irconfig.DesyncStrategyNone,
			desyncStrategyOptions,
		)
		if err != nil {
			return nil, err
		}
		if st.desyncStrategy == irconfig.DesyncStrategyTTLPoison {
			st.desyncPoisonMode, err = s.promptChoice(
				"TTL poison decoy mode",
				"How the fake ClientHello decoy is discarded before reaching Kharej.",
				irconfig.DesyncPoisonModeTTL,
				desyncPoisonModeOptions,
			)
			if err != nil {
				return nil, err
			}
			st.desyncPoisonTTL, err = s.promptIntRange(
				"Decoy poison TTL / HopLimit (1-16)",
				"Hops before the decoy packet expires (typically 3-6 hops to pass ISP DPI but drop before Kharej).",
				irconfig.DefaultDesyncPoisonTTL,
				irconfig.MinDesyncPoisonTTL,
				irconfig.MaxDesyncPoisonTTL,
			)
			if err != nil {
				return nil, err
			}
		}

		st.multipathMode, err = s.promptChoice(
			"Multi-Path scheduling mode",
			"Active-Active Multi-Path striping or redundancy across IPv6/IPv4 or /64 source stripes.",
			st.multipathMode,
			multipathModeOptions,
		)
		if err != nil {
			return nil, err
		}
		if st.multipathMode != irconfig.MultipathModeOff {
			if st.mode == irconfig.ModeDual {
				st.multipathBondDualStack, err = s.promptBool(
					"Bond IPv6 and IPv4 simultaneously (bond_dual_stack)?",
					"Sends traffic across both IPv6 and IPv4 peers concurrently when both are healthy.",
					true,
				)
				if err != nil {
					return nil, err
				}
			}
			if st.ipv6RotationCIDR != "" {
				st.multipathIPv6Stripes, err = s.promptIntRange(
					"IPv6 /64 source stripes (1-4)",
					"Number of distinct source IPv6 addresses rotated concurrently from "+st.ipv6RotationCIDR+".",
					2,
					1,
					irconfig.MaxIPv6Stripes,
				)
				if err != nil {
					return nil, err
				}
			}
		}

		st.poolSessions, err = s.promptIntRange(
			"Pool sessions (1-8)",
			"Concurrent encrypted tunnel sessions maintained in the pool (2 is balanced for most relays).",
			irconfig.DefaultPoolSessions,
			1,
			8,
		)
		if err != nil {
			return nil, err
		}

		st.rotateMin, err = s.promptDurationMin(
			"Session rotation min duration (>= 1m)",
			"Minimum lifetime before proactively rotating a tunnel session to a fresh ephemeral port/IPv6.",
			irconfig.DefaultRotateMinDur,
			time.Minute,
		)
		if err != nil {
			return nil, err
		}

		defaultRotMax := irconfig.DefaultRotateMaxDur
		if defaultRotMax < st.rotateMin {
			defaultRotMax = st.rotateMin
		}
		st.rotateMax, err = s.promptDurationMin(
			fmt.Sprintf("Session rotation max duration (>= %s)", st.rotateMin),
			"Maximum session lifetime before forced rotation (randomized uniformly between min and max).",
			defaultRotMax,
			st.rotateMin,
		)
		if err != nil {
			return nil, err
		}

		st.firewallBackend, err = s.promptChoice(
			"Firewall TCP RST-guard backend",
			"Suppresses kernel TCP RST packets on raw shadow sockets (auto prefers eBPF TCX, falls back to nftables).",
			irconfig.FirewallBackendAuto,
			firewallBackendOptions,
		)
		if err != nil {
			return nil, err
		}

		st.engine, err = s.promptChoice(
			"Transport engine",
			"Must match your Kharej server's transport.engine (v2 recommended).",
			st.engine,
			engineOptions,
		)
		if err != nil {
			return nil, err
		}

		st.cipher, err = s.promptChoice(
			"Stealth AEAD cipher",
			"Encryption cipher for tunnel records (must match Kharej if pinned; auto negotiates).",
			st.cipher,
			cipherOptions,
		)
		if err != nil {
			return nil, err
		}
	}

	if err := s.confirmOverwriteIfExists(st.instance); err != nil {
		return nil, err
	}

	return s.finalizeSetup(&st)
}

func configFileExists(configDir, instance string) (string, bool) {
	cfgPath := filepath.Join(configDir, instance+".yaml")
	info, err := os.Stat(cfgPath)
	return cfgPath, err == nil && !info.IsDir()
}

func (s *session) confirmOverwriteIfExists(instance string) error {
	cfgPath, exists := configFileExists(s.configDir, instance)
	if !exists {
		return nil
	}
	s.printf("\nWarning: configuration file %s already exists.\n", cfgPath)
	overwrite, err := s.promptBool(
		fmt.Sprintf("Overwrite existing configuration %s?", cfgPath),
		"Choose No to keep the existing file untouched and abort setup.",
		false,
	)
	if err != nil {
		return err
	}
	if !overwrite {
		s.printf("Aborted; existing configuration %s was not modified.\n", cfgPath)
		return ErrAborted
	}
	return nil
}

func (s *session) finalizeSetup(st *wizardState) (*Result, error) {
	cfg, err := st.buildConfig()
	if err != nil {
		return nil, err
	}

	cfgPath, err := s.saveConfig(cfg)
	if err != nil {
		return nil, err
	}

	res := &Result{
		Config:     cfg,
		ConfigPath: cfgPath,
	}

	if cfg.Role == irconfig.RoleKharej {
		tok, err := pairing.FromKharejConfig(cfg, st.localV4, st.localV6)
		if err != nil {
			return nil, fmt.Errorf("wizard: build pairing token: %w", err)
		}
		encodedToken, err := pairing.Encode(tok)
		if err != nil {
			return nil, fmt.Errorf("wizard: encode pairing token: %w", err)
		}
		res.PairingToken = encodedToken

		s.printf("\nSaved Kharej configuration to %s (mode 0600).\n", cfgPath)
		s.printf("\nPairing Token (paste this into `paqet-ir init` on your Iran node):\n%s\n", encodedToken)

		if strings.HasPrefix(cfg.Stealth.CertFile, "/root/") || strings.HasPrefix(cfg.Stealth.KeyFile, "/root/") ||
			strings.HasPrefix(cfg.Stealth.CertFile, "/home/") || strings.HasPrefix(cfg.Stealth.KeyFile, "/home/") {
			s.printf("\nNote: Certificate/key path is under /root or /home. If running via systemd with ProtectHome=true,\n")
			s.printf("ensure ReadOnlyPaths= covers the certificate directory or sync renewed certs into /etc/paqet-ir/certs/.\n")
		}

		s.printKharej3xuiHint(cfg.AllowedTargets)
	} else {
		s.printf("\nSaved Iran configuration to %s (mode 0600).\n", cfgPath)
		s.printIran3xuiOutboundSnippets(cfg.Forwards)
	}

	// Optional post-setup systemd enable & start.
	unit := systemdUnitName(cfg.Instance)
	if !s.noStart && s.starter != nil && s.starter.CanStart() {
		startNow, err := s.promptBool(
			fmt.Sprintf("Enable and start %s now?", unit),
			"Runs systemctl enable --now and verifies the service reaches active state.",
			true,
		)
		if err != nil {
			return res, err
		}
		if startNow {
			state, startErr := s.starter.EnableAndStart(s.ctx, cfg.Instance)
			res.ServiceState = state
			if startErr != nil {
				s.printf("Warning: failed to enable/start %s (state: %s): %v\n", unit, state, startErr)
			} else {
				res.ServiceStarted = true
				s.printf("Enabled and started %s (state: %s).\n", unit, state)
			}
		}
	}

	s.printNextCommands(cfg.Instance)
	return res, nil
}

func (s *session) printNextCommands(instance string) {
	s.printf("\nNext commands:\n")
	s.printf("  paqet-ir manage\n")
	s.printf("  paqet-ir doctor --evade\n")
	s.printf("  systemctl status paqet-ir@%s\n", instance)
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func safeLocalMTU(linkMTU, minMTU, maxMTU int) (int, bool) {
	if linkMTU <= 0 {
		return 0, false
	}
	return clampInt(linkMTU-mtuHeaderHeadroom, minMTU, maxMTU), true
}

// clampImportedMTUs enforces the Min-MTU Safeguard during pairing-token import:
// imported token MTUs are clamped against the locally discovered interface link MTU
// (FamilyInfo.MTU — strictly the NIC link MTU, never a jumbo RA RouteMTU) minus
// L3/L4 header headroom so constrained links avoid silent PMTU blackholes.
func clampImportedMTUs(mtuV4, mtuV6 int, snap netdisc.LinkSnapshot, hasSnap bool) (int, int, []string) {
	if !hasSnap {
		return mtuV4, mtuV6, nil
	}
	var notes []string
	if snap.IPv4 != nil {
		if safeMaxV4, ok := safeLocalMTU(snap.IPv4.MTU, minMTUIPv4, maxMTUIPv4); ok && mtuV4 > safeMaxV4 {
			iface := strings.TrimSpace(snap.IPv4.InterfaceName)
			if iface == "" {
				iface = "IPv4"
			}
			notes = append(notes, fmt.Sprintf("clamped imported mtu_ipv4 from %d to %d (local %s link MTU %d minus %dB header headroom).",
				mtuV4, safeMaxV4, iface, snap.IPv4.MTU, mtuHeaderHeadroom))
			mtuV4 = safeMaxV4
		}
	}
	if snap.IPv6 != nil {
		if safeMaxV6, ok := safeLocalMTU(snap.IPv6.MTU, minMTUIPv6, maxMTUIPv6); ok && mtuV6 > safeMaxV6 {
			iface := strings.TrimSpace(snap.IPv6.InterfaceName)
			if iface == "" {
				iface = "IPv6"
			}
			notes = append(notes, fmt.Sprintf("clamped imported mtu_ipv6 from %d to %d (local %s link MTU %d minus %dB header headroom).",
				mtuV6, safeMaxV6, iface, snap.IPv6.MTU, mtuHeaderHeadroom))
			mtuV6 = safeMaxV6
		}
	}
	return mtuV4, mtuV6, notes
}

func (s *session) saveConfig(cfg *irconfig.Config) (string, error) {
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return "", fmt.Errorf("wizard: generated config failed validation: %w", err)
	}

	_, statErr := os.Stat(s.configDir)
	createdDir := os.IsNotExist(statErr)
	if err := os.MkdirAll(s.configDir, 0o700); err != nil {
		return "", fmt.Errorf("wizard: create config directory %q: %w", s.configDir, err)
	}
	if createdDir {
		_ = os.Chmod(s.configDir, 0o700)
	}

	cfgPath := filepath.Join(s.configDir, cfg.Instance+".yaml")
	if err := cfg.Save(cfgPath); err != nil {
		return "", fmt.Errorf("wizard: save config %q: %w", cfgPath, err)
	}
	return cfgPath, nil
}

func (s *session) promptPairingTokenImport() (pairing.Token, bool, error) {
	s.printf("\n  Help: Paste the paqet-ir:// token printed by `paqet-ir init` on your Kharej server\n")
	s.printf("        to auto-fill peer IPs, port, SNI, PSK, stealth, engine, cipher, and multipath.\n")
	s.printf("        Leave empty and press Enter to enter every field manually.\n")
	for {
		raw, err := s.readLine("Paste Kharej pairing token (paqet-ir://..., or leave empty for manual entry): ")
		if err != nil {
			return pairing.Token{}, false, err
		}
		if raw == "" {
			return pairing.Token{}, false, nil
		}
		tok, err := pairing.Decode(raw)
		if err != nil {
			s.printf("Invalid pairing token: %v\n", err)
			continue
		}
		return tok, true, nil
	}
}

func validateKharejTunnelPort(raw string, occupied []OccupiedPort) (uint16, string, error) {
	trimmed := strings.TrimSpace(raw)
	force := strings.HasSuffix(trimmed, "!")
	portStr := strings.TrimSuffix(trimmed, "!")
	port, err := parsePort(portStr)
	if err != nil {
		return 0, "", err
	}
	conflicts := findTunnelPortConflicts(occupied, port)
	if len(conflicts) > 0 && !force {
		return 0, "", fmt.Errorf("port %d/tcp is already in use (%s). Choose an unoccupied port (or append '!' to force override for fallback sharing)",
			port, formatConflicts(conflicts))
	}
	if len(conflicts) > 0 && force {
		return port, fmt.Sprintf("overriding occupied port %d/tcp (%s) as requested", port, formatConflicts(conflicts)), nil
	}
	return port, "", nil
}

func (s *session) promptKharejTunnelPort() (uint16, error) {
	s.printf("\n  Help: Public TCP port Kharej listens on for Iran tunnel handshakes (1-65535).\n")
	s.printf("        Checked live against occupied host sockets; append '!' (e.g. 443!) only if intentionally sharing with a decoy fallback.\n")
	for {
		raw, err := s.readLine("Tunnel TCP port (1-65535, no default): ")
		if err != nil {
			return 0, err
		}
		port, warn, err := validateKharejTunnelPort(raw, s.occupied)
		if err != nil {
			if strings.Contains(err.Error(), "already in use") {
				s.printf("Error: %v.\n", err)
			} else {
				s.printf("Invalid port: %v\n", err)
			}
			continue
		}
		if warn != "" {
			s.printf("Warning: %s.\n", warn)
		}
		return port, nil
	}
}

func (s *session) promptPortNoCollision(label, help string) (uint16, error) {
	if help != "" {
		s.printf("\n  Help: %s\n", help)
	}
	for {
		raw, err := s.readLine(label + ": ")
		if err != nil {
			return 0, err
		}
		port, err := parsePort(raw)
		if err != nil {
			s.printf("Invalid port: %v\n", err)
			continue
		}
		return port, nil
	}
}

func (s *session) promptKharejTLS() (sni, certFile, keyFile string, err error) {
	certs, discoverErr := s.loadCaddyCerts()
	if discoverErr != nil {
		s.printf("Warning: Caddy certificate scan failed (%v); falling back to manual entry.\n", discoverErr)
	}

	if len(certs) > 0 {
		s.printf("\nDiscovered Caddy TLS certificates:\n")
		s.printf("  Help: Select an auto-discovered ACME certificate or choose 0 / manual to enter PEM paths.\n")
		for i, c := range certs {
			s.printf("  %d) %s — %s\n", i+1, c.Domain, c.CertPath)
		}
		s.printf("  0) manual — Enter SNI domain, certificate PEM, and private key paths manually\n")

		for {
			raw, err := s.readLine(fmt.Sprintf("Select TLS certificate [0-%d or manual]: ", len(certs)))
			if err != nil {
				return "", "", "", err
			}
			lower := strings.ToLower(strings.TrimSpace(raw))
			if lower == "manual" {
				break
			}
			idx, convErr := strconv.Atoi(lower)
			if convErr != nil || idx < 0 || idx > len(certs) {
				s.printf("Please enter a number between 0 and %d (or \"manual\").\n", len(certs))
				continue
			}
			if idx == 0 {
				break
			}
			chosen := certs[idx-1]
			if err := s.prober.FileReadable(chosen.CertPath); err != nil {
				s.printf("Certificate file %q is not readable: %v\n", chosen.CertPath, err)
				continue
			}
			if err := s.prober.FileReadable(chosen.KeyPath); err != nil {
				s.printf("Key file %q is not readable: %v\n", chosen.KeyPath, err)
				continue
			}
			return chosen.Domain, chosen.CertPath, chosen.KeyPath, nil
		}
	}

	sni, err = s.promptSNI()
	if err != nil {
		return "", "", "", err
	}
	certFile, err = s.promptReadableFile(
		"TLS certificate PEM path",
		"Fullchain PEM certificate matching your SNI domain (e.g. /etc/paqet-ir/certs/site.crt).",
	)
	if err != nil {
		return "", "", "", err
	}
	keyFile, err = s.promptReadableFile(
		"TLS private key PEM path",
		"Private key PEM corresponding to the certificate above (mode 0600 recommended).",
	)
	if err != nil {
		return "", "", "", err
	}
	return sni, certFile, keyFile, nil
}

func (s *session) promptReadableFile(label, help string) (string, error) {
	if help != "" {
		s.printf("\n  Help: %s\n", help)
	}
	for {
		raw, err := s.readLine(label + ": ")
		if err != nil {
			return "", err
		}
		if raw == "" {
			s.printf("Path is required.\n")
			continue
		}
		if err := s.prober.FileReadable(raw); err != nil {
			s.printf("Cannot read %q: %v\n", raw, err)
			continue
		}
		return raw, nil
	}
}

func validateOptionalHostPort(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if isAllDigits(trimmed) {
		p, err := parsePort(trimmed)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("127.0.0.1:%d", p), nil
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("invalid host:port %q (expected e.g. 127.0.0.1:<port> or bare port)", raw)
	}
	if _, err := parsePort(portStr); err != nil {
		return "", fmt.Errorf("invalid port in %q: %w", raw, err)
	}
	return trimmed, nil
}

func (s *session) promptOptionalHostPort(label, help string) (string, error) {
	if help != "" {
		s.printf("\n  Help: %s\n", help)
	}
	for {
		raw, err := s.readLine(label + ": ")
		if err != nil {
			return "", err
		}
		normalized, err := validateOptionalHostPort(raw)
		if err != nil {
			s.printf("%v\n", err)
			continue
		}
		return normalized, nil
	}
}

func validateAllowedTargetsInput(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[netip.AddrPort]struct{}, len(parts))
	targets := make([]string, 0, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		ap, err := parseBridgeEndpoint(item)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed target %q: %w", item, err)
		}
		if _, dup := seen[ap]; dup {
			return nil, fmt.Errorf("duplicate allowed target %q", item)
		}
		seen[ap] = struct{}{}
		targets = append(targets, ap.String())
	}
	return targets, nil
}

func (s *session) promptAllowedTargets() ([]string, error) {
	s.printf("\n  Help: Whitelist local Kharej endpoints that Iran forwards are permitted to dial (fail-closed security).\n")
	s.printf("        Enter comma-separated bare ports (e.g. 2053 -> 127.0.0.1:2053) or full loopback IP:port (e.g. [::1]:2053).\n")
	s.printf("        Leave empty to allow any local loopback target (127.0.0.1 / ::1).\n")
	for {
		raw, err := s.readLine("Allowed Kharej target endpoints (comma-separated port or IP:port, empty for any loopback): ")
		if err != nil {
			return nil, err
		}
		targets, err := validateAllowedTargetsInput(raw)
		if err != nil {
			s.printf("%v\n", err)
			continue
		}
		return targets, nil
	}
}

func validateIPv6RotationCIDR(raw, defaultCIDR string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = defaultCIDR
	}
	lower := strings.ToLower(trimmed)
	if lower == "none" || lower == "off" || lower == "no" {
		return "", nil
	}
	pfx, err := netip.ParsePrefix(trimmed)
	if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() {
		return "", fmt.Errorf("invalid IPv6 CIDR %q", trimmed)
	}
	if pfx.Bits() < 64 || pfx.Bits() > 128 {
		return "", fmt.Errorf("IPv6 rotation CIDR %q must be /64 or smaller (prefix length 64..128)", trimmed)
	}
	if pfx.Addr().IsLoopback() || pfx.Addr().IsMulticast() || pfx.Addr().IsLinkLocalUnicast() || pfx.Addr().IsUnspecified() {
		return "", fmt.Errorf("IPv6 rotation CIDR %q must be a routable unicast IPv6 prefix", trimmed)
	}
	return pfx.Masked().String(), nil
}

func (s *session) promptIPv6RotationCIDR(defaultCIDR string) (string, error) {
	s.printf("\n  Help: Rotates outgoing IPv6 source addresses across your routed /64 prefix to resist per-IP DPI tracking.\n")
	s.printf("        Press Enter to accept the detected prefix, or type \"none\" to disable.\n")
	for {
		prompt := fmt.Sprintf("IPv6 source rotation CIDR (/64..128, or \"none\" to disable) [%s]: ", defaultCIDR)
		raw, err := s.readLine(prompt)
		if err != nil {
			return "", err
		}
		cidr, err := validateIPv6RotationCIDR(raw, defaultCIDR)
		if err != nil {
			s.printf("%v\n", err)
			continue
		}
		return cidr, nil
	}
}

func validateForwardListen(raw, proto string, usedListen map[string]struct{}, occupied []OccupiedPort) (netip.AddrPort, error) {
	ap, err := parseBridgeEndpoint(raw)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid listen address: %w", err)
	}
	listenKey := proto + ":" + ap.String()
	if _, dup := usedListen[listenKey]; dup {
		return netip.AddrPort{}, fmt.Errorf("listen address %s (%s) is already configured in this wizard session", ap, proto)
	}
	if conflicts := findEndpointConflicts(occupied, proto, ap); len(conflicts) > 0 {
		return netip.AddrPort{}, fmt.Errorf("%s (%s) conflicts with an occupied port (%s). Choose another local port",
			ap, proto, formatConflicts(conflicts))
	}
	return ap, nil
}

func (s *session) promptForwards() ([]irconfig.ForwardConfig, map[netip.AddrPort]struct{}, error) {
	var forwards []irconfig.ForwardConfig
	usedNames := make(map[string]struct{})
	usedListen := make(map[string]struct{})
	usedTCPListens := make(map[netip.AddrPort]struct{})

	s.printf("\nConfigure local loopback forwards:\n")
	s.printf("  Flow: %s\n", iranForwardFlowHelp)
	s.printf("  Tip:  You may enter a bare port number (e.g. 2053 -> 127.0.0.1:2053) or full IP:port (including [::1]:port).\n")

	for {
		var name string
		for {
			raw, err := s.readLine("\nForward name (e.g. vless-main): ")
			if err != nil {
				return nil, nil, err
			}
			if raw == "" {
				s.printf("Forward name is required.\n")
				continue
			}
			if _, dup := usedNames[raw]; dup {
				s.printf("Forward name %q is already used.\n", raw)
				continue
			}
			name = raw
			break
		}

		proto, err := s.promptChoice(
			"Forward protocol",
			"Choose TCP for Xray/VLESS streams or UDP for datagram workloads.",
			irconfig.ProtoTCP,
			protoOptions,
		)
		if err != nil {
			return nil, nil, err
		}

		s.printf("  Help: %s\n", iranForwardFlowHelp)
		s.printf("        Local port on Iran where your Iran Xray outbound sends traffic. Bare port (e.g. 18001) auto-normalizes to 127.0.0.1:18001; [::1]:port also accepted.\n")
		var listenAP netip.AddrPort
		for {
			raw, err := s.readLine("Local loopback listen address (bare port or IP:port, no default): ")
			if err != nil {
				return nil, nil, err
			}
			ap, err := validateForwardListen(raw, proto, usedListen, s.occupied)
			if err != nil {
				if strings.Contains(err.Error(), "conflicts with an occupied port") {
					s.printf("Error: %v.\n", err)
				} else {
					s.printf("%v\n", err)
				}
				continue
			}
			listenAP = ap
			break
		}

		s.printf("  Help: %s\n", iranForwardFlowHelp)
		s.printf("        Loopback port on Kharej where your Kharej Xray inbound listens. Bare port (e.g. 28001) auto-normalizes to 127.0.0.1:28001; [::1]:port also accepted.\n")
		var targetAP netip.AddrPort
		for {
			raw, err := s.readLine("Kharej loopback target address (bare port or IP:port, no default): ")
			if err != nil {
				return nil, nil, err
			}
			ap, err := parseBridgeEndpoint(raw)
			if err != nil {
				s.printf("Invalid target address: %v\n", err)
				continue
			}
			targetAP = ap
			break
		}

		usedNames[name] = struct{}{}
		usedListen[proto+":"+listenAP.String()] = struct{}{}
		if proto == irconfig.ProtoTCP {
			usedTCPListens[listenAP] = struct{}{}
		}
		forwards = append(forwards, irconfig.ForwardConfig{
			Name:     name,
			Protocol: proto,
			Listen:   listenAP.String(),
			Target:   targetAP.String(),
		})

		more, err := s.promptBool("Add another forward?", "", false)
		if err != nil {
			return nil, nil, err
		}
		if !more {
			break
		}
	}

	return forwards, usedTCPListens, nil
}

func validateStatusListen(raw string, kharejTunnelPort uint16, usedTCPListens map[netip.AddrPort]struct{}, occupied []OccupiedPort) (netip.AddrPort, error) {
	ap, err := parseLoopbackEndpoint(raw)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid status listen address: %w", err)
	}
	if kharejTunnelPort != 0 && ap.Port() == kharejTunnelPort {
		return netip.AddrPort{}, fmt.Errorf("status port %d collides with configured tunnel_port %d", ap.Port(), kharejTunnelPort)
	}
	if _, dup := usedTCPListens[ap]; dup {
		return netip.AddrPort{}, fmt.Errorf("status listen %s collides with a configured TCP forward", ap)
	}
	if conflicts := findEndpointConflicts(occupied, irconfig.ProtoTCP, ap); len(conflicts) > 0 {
		return netip.AddrPort{}, fmt.Errorf("status listen %s conflicts with an occupied port (%s). Choose another loopback port",
			ap, formatConflicts(conflicts))
	}
	return ap, nil
}

func (s *session) promptStatusConfig(kharejTunnelPort uint16, usedTCPListens map[netip.AddrPort]struct{}) (irconfig.StatusConfig, error) {
	enabled, err := s.promptBool(
		"Enable loopback-only JSON status endpoint?",
		"Exposes local /status and /healthz telemetry on loopback for `paqet-ir manage` (never public).",
		false,
	)
	if err != nil {
		return irconfig.StatusConfig{}, err
	}
	if !enabled {
		return irconfig.StatusConfig{Enabled: false}, nil
	}

	s.printf("  Help: Loopback address for local telemetry. Enter a bare port (e.g. 19101 -> 127.0.0.1:19101) or full loopback IP:port (e.g. [::1]:19101).\n")
	for {
		raw, err := s.readLine("Status listen address (bare port or loopback IP:port, no default): ")
		if err != nil {
			return irconfig.StatusConfig{}, err
		}
		ap, err := validateStatusListen(raw, kharejTunnelPort, usedTCPListens, s.occupied)
		if err != nil {
			if strings.Contains(err.Error(), "collides") || strings.Contains(err.Error(), "conflicts") {
				s.printf("Error: %v.\n", err)
			} else {
				s.printf("%v\n", err)
			}
			continue
		}
		return irconfig.StatusConfig{
			Enabled: true,
			Listen:  ap.String(),
		}, nil
	}
}

func validateInstanceSlug(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if !instanceSlugRe.MatchString(trimmed) {
		return fmt.Errorf("invalid instance %q: must match ^[a-z0-9][a-z0-9_-]{0,31}$", trimmed)
	}
	return nil
}

func (s *session) promptInstance() (string, error) {
	s.printf("\n  Help: Short unique identifier for this tunnel (<config-dir>/<instance>.yaml & paqet-ir@<instance>.service).\n")
	for {
		raw, err := s.readLine("Instance slug (lowercase a-z, 0-9, _, -; e.g. edge-eu): ")
		if err != nil {
			return "", err
		}
		if err := validateInstanceSlug(raw); err != nil {
			s.printf("%v\n", err)
			continue
		}
		return raw, nil
	}
}

func (s *session) promptProfile(def string) (string, error) {
	return s.promptChoice(
		"Transport performance profile",
		"Select latency/throughput/FEC tuning preset (balanced fits most daily multi-user relays).",
		def,
		profileOptions,
	)
}

func (s *session) promptSNI() (string, error) {
	s.printf("\n  Help: Fully-qualified domain name presented in TLS 1.3 ClientHello SNI (must match Kharej's certificate).\n")
	for {
		raw, err := s.readLine("TLS SNI domain (FQDN): ")
		if err != nil {
			return "", err
		}
		if err := validateSNI(raw); err != nil {
			s.printf("Invalid SNI: %v\n", err)
			continue
		}
		return raw, nil
	}
}

func (s *session) promptPSK() (string, error) {
	s.printf("\n  Help: 32-byte pre-shared key copied from your Kharej config (44-char base64 or 64-char hex).\n")
	for {
		raw, err := s.readLine("Pre-shared key (32-byte base64 or 64-char hex): ")
		if err != nil {
			return "", err
		}
		if _, err := irconfig.DecodePSK(raw); err != nil {
			s.printf("Invalid PSK: %v\n", err)
			continue
		}
		return raw, nil
	}
}

func validateIPv4Addr(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("invalid IPv4 address %q", raw)
	}
	return addr.String(), nil
}

func validateIPv6Addr(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is6() || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("invalid IPv6 address %q", raw)
	}
	return addr.String(), nil
}

func (s *session) promptIPv4(label, help string) (string, error) {
	if help != "" {
		s.printf("\n  Help: %s\n", help)
	}
	for {
		raw, err := s.readLine(label + ": ")
		if err != nil {
			return "", err
		}
		ip, err := validateIPv4Addr(raw)
		if err != nil {
			s.printf("%v\n", err)
			continue
		}
		return ip, nil
	}
}

func (s *session) promptIPv6(label, help string) (string, error) {
	if help != "" {
		s.printf("\n  Help: %s\n", help)
	}
	for {
		raw, err := s.readLine(label + ": ")
		if err != nil {
			return "", err
		}
		ip, err := validateIPv6Addr(raw)
		if err != nil {
			s.printf("%v\n", err)
			continue
		}
		return ip, nil
	}
}

func parseChoiceInput(raw, def string, opts []choiceOption) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" && def != "" {
		trimmed = def
	}
	if n, err := strconv.Atoi(trimmed); err == nil {
		if n >= 1 && n <= len(opts) {
			return opts[n-1].Value, nil
		}
	}
	lower := strings.ToLower(trimmed)
	for _, opt := range opts {
		if lower == opt.Value {
			return opt.Value, nil
		}
	}
	names := make([]string, len(opts))
	for i, opt := range opts {
		names[i] = opt.Value
	}
	return "", fmt.Errorf("invalid choice %q (enter 1-%d or one of: %s)", raw, len(opts), strings.Join(names, ", "))
}

func (s *session) promptChoice(title, help, def string, opts []choiceOption) (string, error) {
	s.printf("\n%s:\n", title)
	if help != "" {
		s.printf("  Help: %s\n", help)
	}
	for i, opt := range opts {
		defTag := ""
		if def != "" && opt.Value == def {
			defTag = " (default)"
		}
		s.printf("  %d) %s — %s%s\n", i+1, opt.Label, opt.Desc, defTag)
	}
	prompt := fmt.Sprintf("Select [1-%d or name]: ", len(opts))
	if def != "" {
		prompt = fmt.Sprintf("Select [1-%d or name, default: %s]: ", len(opts), def)
	}
	for {
		raw, err := s.readLine(prompt)
		if err != nil {
			return "", err
		}
		choice, err := parseChoiceInput(raw, def, opts)
		if err != nil {
			s.printf("%v\n", err)
			continue
		}
		return choice, nil
	}
}

func (s *session) promptBool(label, help string, def bool) (bool, error) {
	if help != "" {
		s.printf("\n  Help: %s\n", help)
	}
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for {
		raw, err := s.readLine(fmt.Sprintf("%s %s: ", label, hint))
		if err != nil {
			return false, err
		}
		if raw == "" {
			return def, nil
		}
		switch strings.ToLower(raw) {
		case "y", "yes", "true", "1":
			return true, nil
		case "n", "no", "false", "0":
			return false, nil
		default:
			s.printf("Please enter y or n.\n")
		}
	}
}

func validateIntRange(raw string, def, minVal, maxVal int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < minVal || n > maxVal {
		return 0, fmt.Errorf("value must be an integer between %d and %d", minVal, maxVal)
	}
	return n, nil
}

func (s *session) promptIntRange(label, help string, def, minVal, maxVal int) (int, error) {
	if help != "" {
		s.printf("\n  Help: %s\n", help)
	}
	for {
		raw, err := s.readLine(fmt.Sprintf("%s [%d]: ", label, def))
		if err != nil {
			return 0, err
		}
		n, err := validateIntRange(raw, def, minVal, maxVal)
		if err != nil {
			s.printf("%v\n", err)
			continue
		}
		return n, nil
	}
}

func validateDurationMin(raw string, def, minVal time.Duration) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q (use Go duration syntax such as 20m or 45m)", trimmed)
	}
	if d < minVal {
		return 0, fmt.Errorf("duration must be >= %s", minVal)
	}
	return d, nil
}

func (s *session) promptDurationMin(label, help string, def, minVal time.Duration) (time.Duration, error) {
	if help != "" {
		s.printf("\n  Help: %s\n", help)
	}
	for {
		raw, err := s.readLine(fmt.Sprintf("%s [%s]: ", label, def))
		if err != nil {
			return 0, err
		}
		d, err := validateDurationMin(raw, def, minVal)
		if err != nil {
			s.printf("%v\n", err)
			continue
		}
		return d, nil
	}
}

func (s *session) readLine(prompt string) (string, error) {
	if err := s.ctx.Err(); err != nil {
		return "", err
	}
	s.printf("%s", prompt)
	line, err := s.reader.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return strings.TrimSpace(line), nil
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (s *session) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(s.out, format, args...)
}

func (s *session) printKharej3xuiHint(allowedTargets []string) {
	s.printf("\nNext step (Kharej 3x-ui / Xray loopback inbound):\n")
	if len(allowedTargets) > 0 {
		s.printf("  Configure your Kharej Xray VLESS inbound (security: none, encryption: none) to listen on:\n")
		for _, target := range allowedTargets {
			s.printf("    - %s\n", target)
		}
	} else {
		s.printf("  Configure your Kharej Xray VLESS inbound (security: none, encryption: none) on a free loopback\n")
		s.printf("  address (e.g. 127.0.0.1:<target_port>) matching the target port you enter on the Iran node.\n")
	}
}

func (s *session) printIran3xuiOutboundSnippets(forwards []irconfig.ForwardConfig) {
	s.printf("\nNext step (Iran 3x-ui Xray Outbound JSON snippet):\n")
	for _, f := range forwards {
		ap, err := netip.ParseAddrPort(f.Listen)
		if err != nil {
			continue
		}
		if f.Protocol == irconfig.ProtoUDP {
			s.printf("  # UDP forward %q: send local UDP traffic to %s -> Kharej %s\n", f.Name, f.Listen, f.Target)
			continue
		}
		snippet := build3xuiVLESSOutbound(f.Name, ap.Addr().String(), int(ap.Port()))
		data, err := json.MarshalIndent(snippet, "", "  ")
		if err != nil {
			continue
		}
		s.printf("\n# Forward %q (%s -> Kharej %s):\n%s\n", f.Name, f.Listen, f.Target, string(data))
	}
}

type xrayOutbound struct {
	Tag            string             `json:"tag"`
	Protocol       string             `json:"protocol"`
	Settings       xrayVLESSSettings  `json:"settings"`
	StreamSettings xrayStreamSettings `json:"streamSettings"`
}

type xrayVLESSSettings struct {
	VNext []xrayVNext `json:"vnext"`
}

type xrayVNext struct {
	Address string          `json:"address"`
	Port    int             `json:"port"`
	Users   []xrayVLESSUser `json:"users"`
}

type xrayVLESSUser struct {
	ID         string `json:"id"`
	Encryption string `json:"encryption"`
}

type xrayStreamSettings struct {
	Network  string `json:"network"`
	Security string `json:"security"`
}

func build3xuiVLESSOutbound(name, address string, port int) xrayOutbound {
	return xrayOutbound{
		Tag:      "paqet-ir-" + name,
		Protocol: "vless",
		Settings: xrayVLESSSettings{
			VNext: []xrayVNext{
				{
					Address: address,
					Port:    port,
					Users: []xrayVLESSUser{
						{
							ID:         "<MATCH_KHAREJ_XRAY_UUID>",
							Encryption: "none",
						},
					},
				},
			},
		},
		StreamSettings: xrayStreamSettings{
			Network:  "tcp",
			Security: "none",
		},
	}
}

func generatePSK() (string, error) {
	var raw [irconfig.PSKByteLength]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw[:]), nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parsePort(raw string) (uint16, error) {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %q must be an integer in [1, 65535]", raw)
	}
	return uint16(p), nil
}

// parseBridgeEndpoint parses a loopback or private bridge endpoint.
// A bare port number (e.g. "2053") is auto-normalized to 127.0.0.1:2053.
func parseBridgeEndpoint(raw string) (netip.AddrPort, error) {
	trimmed := strings.TrimSpace(raw)
	if isAllDigits(trimmed) {
		port, err := parsePort(trimmed)
		if err != nil {
			return netip.AddrPort{}, err
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port), nil
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("must be bare port or literal IP:port (%w)", err)
	}
	port, err := parsePort(portStr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Is4In6() {
		return netip.AddrPort{}, fmt.Errorf("host %q must be a literal IP address (e.g. 127.0.0.1 or ::1)", host)
	}
	if addr.IsUnspecified() {
		return netip.AddrPort{}, fmt.Errorf("host %q must not be a wildcard address (0.0.0.0 or ::)", host)
	}
	if !addr.IsLoopback() && !addr.IsPrivate() {
		return netip.AddrPort{}, fmt.Errorf("host %q must be loopback (127.0.0.1 / ::1) or private, not a public IP", host)
	}
	return netip.AddrPortFrom(addr.Unmap(), port), nil
}

// parseLoopbackEndpoint parses a strictly loopback endpoint.
// A bare port number (e.g. "19101") is auto-normalized to 127.0.0.1:19101.
func parseLoopbackEndpoint(raw string) (netip.AddrPort, error) {
	ap, err := parseBridgeEndpoint(raw)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if !ap.Addr().IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("host %q must be a literal loopback IP (127.0.0.1 or ::1)", ap.Addr())
	}
	return ap, nil
}

func validateSNI(sni string) error {
	s := strings.TrimSpace(sni)
	if s == "" {
		return errors.New("sni is required")
	}
	if len(s) > 253 {
		return fmt.Errorf("sni %q exceeds 253 characters", s)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return fmt.Errorf("sni %q must be a domain name, not an IP address", s)
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return fmt.Errorf("sni %q must be a valid fully-qualified domain name", s)
	}
	for _, lbl := range labels {
		if !dnsLabelRe.MatchString(lbl) {
			return fmt.Errorf("sni %q contains invalid DNS label %q", s, lbl)
		}
	}
	return nil
}

func formatConflicts(conflicts []OccupiedPort) string {
	parts := make([]string, len(conflicts))
	for i, c := range conflicts {
		parts[i] = c.String()
	}
	return strings.Join(parts, ", ")
}
