//go:build linux

package wizard

import (
	"bufio"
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
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/pairing"
)

const (
	// DefaultConfigDir is the default directory where instance YAML files are saved.
	DefaultConfigDir = "/etc/paqet-ir"

	// mtuHeaderHeadroom reserves L3/L4 header space (IPv4/IPv6 + TCP + Timestamps options)
	// when computing safe local MTU ceilings during pairing-token import.
	mtuHeaderHeadroom = 80
	minMTUIPv4        = 576
	maxMTUIPv4        = 1460
	minMTUIPv6        = 1120
	maxMTUIPv6        = 1420
)

var (
	instanceSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	dnsLabelRe     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// Options configures an interactive paqet-ir setup wizard run.
type Options struct {
	ConfigDir string
	In        io.Reader
	Out       io.Writer
	Prober    SystemProber
}

// Result captures the generated configuration, saved YAML path, and (for Kharej)
// the compact paqet-ir:// pairing token.
type Result struct {
	Config       *irconfig.Config
	ConfigPath   string
	PairingToken string
}

// Run executes the interactive zero-hardcode setup wizard for either Kharej or Iran.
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

	w := &session{
		ctx:       ctx,
		configDir: configDir,
		reader:    bufio.NewReader(in),
		out:       out,
		prober:    prober,
	}

	return w.run()
}

type session struct {
	ctx       context.Context
	configDir string
	reader    *bufio.Reader
	out       io.Writer
	prober    SystemProber

	snap     netdisc.LinkSnapshot
	hasSnap  bool
	occupied []OccupiedPort
}

func (s *session) run() (*Result, error) {
	s.printf("paqet-ir Interactive Setup Wizard\n")
	s.printf("=================================\n")

	// Auto-detect network interfaces, IPs, MTUs, and prefix lengths.
	snap, err := s.prober.DiscoverNetwork(s.ctx)
	if err != nil {
		s.printf("Warning: automatic network discovery failed (%v); continuing with manual/auto inputs.\n", err)
	} else {
		s.snap = snap
		s.hasSnap = true
		s.printNetworkSummary(snap)
	}

	// Scan currently occupied TCP/UDP ports to prevent collisions with 3x-ui, Caddy, xray, SSH.
	occupied, err := s.prober.ScanOccupiedPorts(s.ctx)
	if err != nil {
		s.printf("Warning: occupied port scan failed (%v); live port conflict checks disabled.\n", err)
	} else {
		s.occupied = occupied
		s.printf("Detected %d occupied local TCP/UDP listening sockets.\n", len(occupied))
	}

	role, err := s.promptChoice("Select node role (kharej / iran)", "", []string{irconfig.RoleKharej, irconfig.RoleIran})
	if err != nil {
		return nil, err
	}

	switch role {
	case irconfig.RoleKharej:
		return s.runKharej()
	case irconfig.RoleIran:
		return s.runIran()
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

func (s *session) detectedModeDefault() string {
	if !s.hasSnap {
		return ""
	}
	switch {
	case s.snap.IPv4 != nil && s.snap.IPv6 != nil:
		return irconfig.ModeDual
	case s.snap.IPv6 != nil:
		return irconfig.ModeIPv6
	case s.snap.IPv4 != nil:
		return irconfig.ModeIPv4
	default:
		return ""
	}
}

func (s *session) runKharej() (*Result, error) {
	instance, err := s.promptInstance()
	if err != nil {
		return nil, err
	}

	mode, err := s.promptChoice("Network mode (dual / ipv6 / ipv4)", s.detectedModeDefault(),
		[]string{irconfig.ModeDual, irconfig.ModeIPv6, irconfig.ModeIPv4})
	if err != nil {
		return nil, err
	}

	preferIPv6 := true
	if mode == irconfig.ModeDual {
		preferIPv6, err = s.promptBool("Prefer IPv6 over IPv4?", true)
		if err != nil {
			return nil, err
		}
	} else if mode == irconfig.ModeIPv4 {
		preferIPv6 = false
	}

	// Determine Kharej's reachable IPv4/IPv6 for the pairing token (auto-detected if available).
	var localV4, localV6 string
	if mode == irconfig.ModeDual || mode == irconfig.ModeIPv4 {
		if s.hasSnap && s.snap.IPv4 != nil && s.snap.IPv4.LocalIP.IsValid() {
			localV4 = s.snap.IPv4.LocalIP.String()
		} else {
			localV4, err = s.promptIPv4("Kharej public IPv4 address (for pairing token)")
			if err != nil {
				return nil, err
			}
		}
	}
	if mode == irconfig.ModeDual || mode == irconfig.ModeIPv6 {
		if s.hasSnap && s.snap.IPv6 != nil && s.snap.IPv6.LocalIP.IsValid() {
			localV6 = s.snap.IPv6.LocalIP.String()
		} else {
			localV6, err = s.promptIPv6("Kharej public IPv6 address (for pairing token)")
			if err != nil {
				return nil, err
			}
		}
	}

	tunnelPort, err := s.promptKharejTunnelPort()
	if err != nil {
		return nil, err
	}

	stealthMode, err := s.promptChoice("Stealth mode (auto / tls13_real / stateless_psk)", irconfig.StealthModeAuto,
		[]string{irconfig.StealthModeAuto, irconfig.StealthModeTLS13Real, irconfig.StealthModeStatelessPSK})
	if err != nil {
		return nil, err
	}

	var sni, certFile, keyFile, fallbackAddr string
	if stealthMode != irconfig.StealthModeStatelessPSK {
		sni, certFile, keyFile, err = s.promptKharejTLS()
		if err != nil {
			return nil, err
		}

		fallbackAddr, err = s.promptOptionalHostPort("Optional decoy fallback address (host:port, empty for built-in TLS 404)")
		if err != nil {
			return nil, err
		}
	}

	allowedTargets, err := s.promptAllowedTargets()
	if err != nil {
		return nil, err
	}

	profile, err := s.promptProfile(irconfig.ProfileBalanced)
	if err != nil {
		return nil, err
	}

	var peerV4, peerV6 string
	if mode == irconfig.ModeDual || mode == irconfig.ModeIPv4 {
		peerV4, err = s.promptIPv4("Iran peer IPv4 address (required for BPF & firewall scoping)")
		if err != nil {
			return nil, err
		}
	}
	if mode == irconfig.ModeDual || mode == irconfig.ModeIPv6 {
		peerV6, err = s.promptIPv6("Iran peer IPv6 address (required for BPF & firewall scoping)")
		if err != nil {
			return nil, err
		}
	}

	statusCfg, err := s.promptStatusConfig(tunnelPort, nil)
	if err != nil {
		return nil, err
	}

	psk, err := generatePSK()
	if err != nil {
		return nil, fmt.Errorf("wizard: generate psk: %w", err)
	}

	cfg := &irconfig.Config{
		Role:     irconfig.RoleKharej,
		Instance: instance,
		Network: irconfig.NetworkConfig{
			Interface:  irconfig.AutoValue,
			Mode:       mode,
			PreferIPv6: irconfig.BoolPtr(preferIPv6),
			LocalIPv4:  irconfig.AutoValue,
			LocalIPv6:  irconfig.AutoValue,
			PeerIPv4:   peerV4,
			PeerIPv6:   peerV6,
			TunnelPort: tunnelPort,
			MTUIPv4:    irconfig.DefaultMTUIPv4,
			MTUIPv6:    irconfig.DefaultMTUIPv6,
		},
		Stealth: irconfig.StealthConfig{
			Mode:         stealthMode,
			SNI:          sni,
			PSK:          psk,
			CertFile:     certFile,
			KeyFile:      keyFile,
			FallbackAddr: fallbackAddr,
		},
		Transport: irconfig.TransportConfig{
			Profile: profile,
		},
		AllowedTargets: allowedTargets,
		Status:         statusCfg,
	}

	cfgPath, err := s.saveConfig(cfg)
	if err != nil {
		return nil, err
	}

	tok, err := pairing.FromKharejConfig(cfg, localV4, localV6)
	if err != nil {
		return nil, fmt.Errorf("wizard: build pairing token: %w", err)
	}
	encodedToken, err := pairing.Encode(tok)
	if err != nil {
		return nil, fmt.Errorf("wizard: encode pairing token: %w", err)
	}

	s.printf("\nSaved Kharej configuration to %s (mode 0600).\n", cfgPath)
	s.printf("\nPairing Token (paste this into `paqet-ir init` on your Iran node):\n%s\n", encodedToken)

	if strings.HasPrefix(certFile, "/root/") || strings.HasPrefix(keyFile, "/root/") ||
		strings.HasPrefix(certFile, "/home/") || strings.HasPrefix(keyFile, "/home/") {
		s.printf("\nNote: Certificate/key path is under /root or /home. If running via systemd with ProtectHome=true,\n")
		s.printf("ensure ReadOnlyPaths= covers the certificate directory or sync renewed certs into /etc/paqet-ir/certs/.\n")
	}

	s.printKharej3xuiHint(allowedTargets)

	return &Result{
		Config:       cfg,
		ConfigPath:   cfgPath,
		PairingToken: encodedToken,
	}, nil
}

func (s *session) runIran() (*Result, error) {
	var (
		instance        string
		mode            string
		preferIPv6      = true
		peerV4          string
		peerV6          string
		tunnelPort      uint16
		stealthMode     = irconfig.StealthModeTLS13Real
		cipher          = irconfig.CipherAuto
		sni             string
		psk             string
		profileDefault  = irconfig.ProfileBalanced
		engine          = irconfig.EngineV2
		multipathMode   = irconfig.MultipathModeOff
		mtuV4           = irconfig.DefaultMTUIPv4
		mtuV6           = irconfig.DefaultMTUIPv6
		utlsFingerprint = "chrome"
		zeroChatter     = true
	)

	// Offer pairing token import or manual configuration.
	tok, imported, err := s.promptPairingTokenImport()
	if err != nil {
		return nil, err
	}
	if imported {
		instance = tok.Instance
		mode = tok.Mode
		preferIPv6 = tok.PreferIPv6
		peerV4 = tok.PeerIPv4
		peerV6 = tok.PeerIPv6
		tunnelPort = tok.TunnelPort
		stealthMode = tok.EffectiveStealthMode()
		cipher = tok.EffectiveCipher()
		sni = tok.SNI
		psk = tok.PSK
		profileDefault = tok.Profile
		engine = tok.EffectiveEngine()
		multipathMode = tok.EffectiveMultipathMode()
		mtuV4 = tok.MTUIPv4
		mtuV6 = tok.MTUIPv6
		utlsFingerprint = tok.UTLSFingerprint
		zeroChatter = tok.ZeroChatter

		s.printf("Imported Kharej pairing token: instance=%s mode=%s stealth=%s engine=%s multipath=%s port=%d sni=%s profile=%s\n",
			tok.Instance, tok.Mode, stealthMode, engine, multipathMode, tok.TunnelPort, tok.SNI, tok.Profile)

		mtuV4, mtuV6 = s.clampImportedMTUs(mtuV4, mtuV6)
	} else {
		instance, err = s.promptInstance()
		if err != nil {
			return nil, err
		}
		mode, err = s.promptChoice("Network mode (dual / ipv6 / ipv4)", s.detectedModeDefault(),
			[]string{irconfig.ModeDual, irconfig.ModeIPv6, irconfig.ModeIPv4})
		if err != nil {
			return nil, err
		}
		if mode == irconfig.ModeDual {
			preferIPv6, err = s.promptBool("Prefer IPv6 over IPv4?", true)
			if err != nil {
				return nil, err
			}
		} else if mode == irconfig.ModeIPv4 {
			preferIPv6 = false
		}
		if mode == irconfig.ModeDual || mode == irconfig.ModeIPv4 {
			peerV4, err = s.promptIPv4("Kharej peer IPv4 address")
			if err != nil {
				return nil, err
			}
		}
		if mode == irconfig.ModeDual || mode == irconfig.ModeIPv6 {
			peerV6, err = s.promptIPv6("Kharej peer IPv6 address")
			if err != nil {
				return nil, err
			}
		}
		tunnelPort, err = s.promptPortNoCollision("Kharej tunnel TCP port (1-65535, no default)")
		if err != nil {
			return nil, err
		}
		sni, err = s.promptSNI()
		if err != nil {
			return nil, err
		}
		psk, err = s.promptPSK()
		if err != nil {
			return nil, err
		}
		utlsFingerprint, err = s.promptChoice("uTLS fingerprint (chrome / firefox / safari / randomized)", "chrome",
			[]string{"chrome", "firefox", "safari", "randomized"})
		if err != nil {
			return nil, err
		}
		zeroChatter, err = s.promptBool("Enable zero-idle-chatter mode?", true)
		if err != nil {
			return nil, err
		}
	}

	// IPv6 /64 source rotation auto-detection:
	// Explicitly skip/disable when local IPv6 is /128 (e.g. ir02); offer detected prefix when /64 or broader.
	var ipv6RotationCIDR string
	if mode == irconfig.ModeDual || mode == irconfig.ModeIPv6 {
		if s.hasSnap && s.snap.IPv6 != nil && s.snap.IPv6.SupportsIPv6Rotation() {
			pfx, _ := s.snap.IPv6.LocalPrefix()
			ipv6RotationCIDR, err = s.promptIPv6RotationCIDR(pfx.String())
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

	// Allow overriding KCP profile, pool sessions, and rotation timings.
	profile, err := s.promptProfile(profileDefault)
	if err != nil {
		return nil, err
	}

	sessions, err := s.promptIntRange("Pool sessions (1-8)", irconfig.DefaultPoolSessions, 1, 8)
	if err != nil {
		return nil, err
	}

	rotMin, err := s.promptDurationMin("Session rotation min duration (>= 1m)", irconfig.DefaultRotateMinDur, time.Minute)
	if err != nil {
		return nil, err
	}

	defaultRotMax := irconfig.DefaultRotateMaxDur
	if defaultRotMax < rotMin {
		defaultRotMax = rotMin
	}
	rotMax, err := s.promptDurationMin(fmt.Sprintf("Session rotation max duration (>= %s)", rotMin), defaultRotMax, rotMin)
	if err != nil {
		return nil, err
	}

	forwards, usedTCPListens, err := s.promptForwards()
	if err != nil {
		return nil, err
	}

	statusCfg, err := s.promptStatusConfig(0, usedTCPListens)
	if err != nil {
		return nil, err
	}

	var mpCfg irconfig.MultipathConfig
	if multipathMode != "" && multipathMode != irconfig.MultipathModeOff {
		mpCfg.Enabled = true
		mpCfg.Mode = multipathMode
		if mode == irconfig.ModeDual {
			mpCfg.BondDualStack = true
		}
		if ipv6RotationCIDR != "" {
			mpCfg.IPv6Stripes = 2
		}
	}

	cfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: instance,
		Network: irconfig.NetworkConfig{
			Interface:        irconfig.AutoValue,
			Mode:             mode,
			PreferIPv6:       irconfig.BoolPtr(preferIPv6),
			LocalIPv4:        irconfig.AutoValue,
			LocalIPv6:        irconfig.AutoValue,
			PeerIPv4:         peerV4,
			PeerIPv6:         peerV6,
			TunnelPort:       tunnelPort,
			IPv6RotationCIDR: ipv6RotationCIDR,
			MTUIPv4:          mtuV4,
			MTUIPv6:          mtuV6,
			Multipath:        mpCfg,
		},
		Stealth: irconfig.StealthConfig{
			Mode:            stealthMode,
			Cipher:          cipher,
			SNI:             sni,
			UTLSFingerprint: utlsFingerprint,
			PSK:             psk,
			Idle: irconfig.IdleConfig{
				ZeroChatter: irconfig.BoolPtr(zeroChatter),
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
		Forwards: forwards,
		Status:   statusCfg,
	}

	cfgPath, err := s.saveConfig(cfg)
	if err != nil {
		return nil, err
	}

	s.printf("\nSaved Iran configuration to %s (mode 0600).\n", cfgPath)
	s.printIran3xuiOutboundSnippets(cfg.Forwards)

	return &Result{
		Config:     cfg,
		ConfigPath: cfgPath,
	}, nil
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
func (s *session) clampImportedMTUs(mtuV4, mtuV6 int) (int, int) {
	if !s.hasSnap {
		return mtuV4, mtuV6
	}
	if s.snap.IPv4 != nil {
		if safeMaxV4, ok := safeLocalMTU(s.snap.IPv4.MTU, minMTUIPv4, maxMTUIPv4); ok && mtuV4 > safeMaxV4 {
			iface := strings.TrimSpace(s.snap.IPv4.InterfaceName)
			if iface == "" {
				iface = "IPv4"
			}
			s.printf("Note: clamped imported mtu_ipv4 from %d to %d (local %s link MTU %d minus %dB header headroom).\n",
				mtuV4, safeMaxV4, iface, s.snap.IPv4.MTU, mtuHeaderHeadroom)
			mtuV4 = safeMaxV4
		}
	}
	if s.snap.IPv6 != nil {
		if safeMaxV6, ok := safeLocalMTU(s.snap.IPv6.MTU, minMTUIPv6, maxMTUIPv6); ok && mtuV6 > safeMaxV6 {
			iface := strings.TrimSpace(s.snap.IPv6.InterfaceName)
			if iface == "" {
				iface = "IPv6"
			}
			s.printf("Note: clamped imported mtu_ipv6 from %d to %d (local %s link MTU %d minus %dB header headroom).\n",
				mtuV6, safeMaxV6, iface, s.snap.IPv6.MTU, mtuHeaderHeadroom)
			mtuV6 = safeMaxV6
		}
	}
	return mtuV4, mtuV6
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

func (s *session) promptKharejTunnelPort() (uint16, error) {
	for {
		raw, err := s.readLine("Tunnel TCP port (1-65535, no default): ")
		if err != nil {
			return 0, err
		}
		force := strings.HasSuffix(raw, "!")
		portStr := strings.TrimSuffix(raw, "!")
		port, err := parsePort(portStr)
		if err != nil {
			s.printf("Invalid port: %v\n", err)
			continue
		}
		conflicts := findTunnelPortConflicts(s.occupied, port)
		if len(conflicts) > 0 && !force {
			s.printf("Error: port %d/tcp is already in use (%s). Choose an unoccupied port (or append '!' to force override for fallback sharing).\n",
				port, formatConflicts(conflicts))
			continue
		}
		if len(conflicts) > 0 && force {
			s.printf("Warning: overriding occupied port %d/tcp (%s) as requested.\n", port, formatConflicts(conflicts))
		}
		return port, nil
	}
}

func (s *session) promptPortNoCollision(label string) (uint16, error) {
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
	certs, discoverErr := s.prober.DiscoverCaddyCerts(s.ctx)
	if discoverErr != nil {
		s.printf("Warning: Caddy certificate scan failed (%v); falling back to manual entry.\n", discoverErr)
	}

	if len(certs) > 0 {
		s.printf("Discovered Caddy TLS certificates:\n")
		for i, c := range certs {
			s.printf("  %d) %s (%s)\n", i+1, c.Domain, c.CertPath)
		}
		s.printf("  0) Manual SNI, certificate, and key entry\n")

		for {
			raw, err := s.readLine(fmt.Sprintf("Select TLS certificate [0-%d]: ", len(certs)))
			if err != nil {
				return "", "", "", err
			}
			idx, convErr := strconv.Atoi(raw)
			if convErr != nil || idx < 0 || idx > len(certs) {
				s.printf("Please enter a number between 0 and %d.\n", len(certs))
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
	certFile, err = s.promptReadableFile("TLS certificate PEM path")
	if err != nil {
		return "", "", "", err
	}
	keyFile, err = s.promptReadableFile("TLS private key PEM path")
	if err != nil {
		return "", "", "", err
	}
	return sni, certFile, keyFile, nil
}

func (s *session) promptReadableFile(label string) (string, error) {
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

func (s *session) promptOptionalHostPort(label string) (string, error) {
	for {
		raw, err := s.readLine(label + ": ")
		if err != nil {
			return "", err
		}
		if raw == "" {
			return "", nil
		}
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil || strings.TrimSpace(host) == "" {
			s.printf("Invalid host:port %q (expected e.g. 127.0.0.1:<port>).\n", raw)
			continue
		}
		if _, err := parsePort(portStr); err != nil {
			s.printf("Invalid port in %q: %v\n", raw, err)
			continue
		}
		return raw, nil
	}
}

func (s *session) promptAllowedTargets() ([]string, error) {
	for {
		raw, err := s.readLine("Allowed Kharej target endpoints (comma-separated loopback IP:port, empty for any loopback): ")
		if err != nil {
			return nil, err
		}
		if raw == "" {
			return nil, nil
		}
		parts := strings.Split(raw, ",")
		seen := make(map[netip.AddrPort]struct{}, len(parts))
		targets := make([]string, 0, len(parts))
		valid := true
		for _, part := range parts {
			item := strings.TrimSpace(part)
			if item == "" {
				continue
			}
			ap, err := parseBridgeEndpoint(item)
			if err != nil {
				s.printf("Invalid allowed target %q: %v\n", item, err)
				valid = false
				break
			}
			if _, dup := seen[ap]; dup {
				s.printf("Duplicate allowed target %q.\n", item)
				valid = false
				break
			}
			seen[ap] = struct{}{}
			targets = append(targets, ap.String())
		}
		if valid {
			return targets, nil
		}
	}
}

func (s *session) promptIPv6RotationCIDR(defaultCIDR string) (string, error) {
	for {
		prompt := fmt.Sprintf("IPv6 source rotation CIDR (/64..128, or \"none\" to disable) [%s]: ", defaultCIDR)
		raw, err := s.readLine(prompt)
		if err != nil {
			return "", err
		}
		if raw == "" {
			raw = defaultCIDR
		}
		lower := strings.ToLower(raw)
		if lower == "none" || lower == "off" || lower == "no" {
			return "", nil
		}
		pfx, err := netip.ParsePrefix(raw)
		if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() {
			s.printf("Invalid IPv6 CIDR %q.\n", raw)
			continue
		}
		if pfx.Bits() < 64 || pfx.Bits() > 128 {
			s.printf("IPv6 rotation CIDR %q must be /64 or smaller (prefix length 64..128).\n", raw)
			continue
		}
		if pfx.Addr().IsLoopback() || pfx.Addr().IsMulticast() || pfx.Addr().IsLinkLocalUnicast() || pfx.Addr().IsUnspecified() {
			s.printf("IPv6 rotation CIDR %q must be a routable unicast IPv6 prefix.\n", raw)
			continue
		}
		return pfx.Masked().String(), nil
	}
}

func (s *session) promptForwards() ([]irconfig.ForwardConfig, map[netip.AddrPort]struct{}, error) {
	var forwards []irconfig.ForwardConfig
	usedNames := make(map[string]struct{})
	usedListen := make(map[string]struct{})
	usedTCPListens := make(map[netip.AddrPort]struct{})

	s.printf("\nConfigure local loopback forwards (Iran local listener -> Kharej loopback target):\n")
	for {
		var name string
		for {
			raw, err := s.readLine("Forward name (e.g. vless-main): ")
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

		proto, err := s.promptChoice("Forward protocol (tcp / udp)", irconfig.ProtoTCP,
			[]string{irconfig.ProtoTCP, irconfig.ProtoUDP})
		if err != nil {
			return nil, nil, err
		}

		var listenAP netip.AddrPort
		for {
			raw, err := s.readLine("Local loopback listen address (e.g. 127.0.0.1:<port>, no default): ")
			if err != nil {
				return nil, nil, err
			}
			ap, err := parseBridgeEndpoint(raw)
			if err != nil {
				s.printf("Invalid listen address: %v\n", err)
				continue
			}
			listenKey := proto + ":" + ap.String()
			if _, dup := usedListen[listenKey]; dup {
				s.printf("Listen address %s (%s) is already configured in this wizard session.\n", ap, proto)
				continue
			}
			if conflicts := findEndpointConflicts(s.occupied, proto, ap); len(conflicts) > 0 {
				s.printf("Error: %s (%s) conflicts with an occupied port (%s). Choose another local port.\n",
					ap, proto, formatConflicts(conflicts))
				continue
			}
			listenAP = ap
			break
		}

		var targetAP netip.AddrPort
		for {
			raw, err := s.readLine("Kharej loopback target address (e.g. 127.0.0.1:<port>, no default): ")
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

		more, err := s.promptBool("Add another forward?", false)
		if err != nil {
			return nil, nil, err
		}
		if !more {
			break
		}
	}

	return forwards, usedTCPListens, nil
}

func (s *session) promptStatusConfig(kharejTunnelPort uint16, usedTCPListens map[netip.AddrPort]struct{}) (irconfig.StatusConfig, error) {
	enabled, err := s.promptBool("Enable loopback-only JSON status endpoint?", false)
	if err != nil {
		return irconfig.StatusConfig{}, err
	}
	if !enabled {
		return irconfig.StatusConfig{Enabled: false}, nil
	}

	for {
		raw, err := s.readLine("Status listen address (loopback IP:port, e.g. 127.0.0.1:<port>, no default): ")
		if err != nil {
			return irconfig.StatusConfig{}, err
		}
		ap, err := parseLoopbackEndpoint(raw)
		if err != nil {
			s.printf("Invalid status listen address: %v\n", err)
			continue
		}
		if kharejTunnelPort != 0 && ap.Port() == kharejTunnelPort {
			s.printf("Error: status port %d collides with configured tunnel_port %d.\n", ap.Port(), kharejTunnelPort)
			continue
		}
		if _, dup := usedTCPListens[ap]; dup {
			s.printf("Error: status listen %s collides with a configured TCP forward.\n", ap)
			continue
		}
		if conflicts := findEndpointConflicts(s.occupied, irconfig.ProtoTCP, ap); len(conflicts) > 0 {
			s.printf("Error: status listen %s conflicts with an occupied port (%s). Choose another loopback port.\n",
				ap, formatConflicts(conflicts))
			continue
		}
		return irconfig.StatusConfig{
			Enabled: true,
			Listen:  ap.String(),
		}, nil
	}
}

func (s *session) promptInstance() (string, error) {
	for {
		raw, err := s.readLine("Instance slug (lowercase a-z, 0-9, _, -; e.g. edge-eu): ")
		if err != nil {
			return "", err
		}
		if !instanceSlugRe.MatchString(raw) {
			s.printf("Invalid instance %q: must match ^[a-z0-9][a-z0-9_-]{0,31}$.\n", raw)
			continue
		}
		return raw, nil
	}
}

func (s *session) promptProfile(def string) (string, error) {
	return s.promptChoice("KCP transport profile (eco / balanced / gaming / throughput / rescue / custom)", def,
		[]string{
			irconfig.ProfileEco,
			irconfig.ProfileBalanced,
			irconfig.ProfileGaming,
			irconfig.ProfileThroughput,
			irconfig.ProfileRescue,
			irconfig.ProfileCustom,
		})
}

func (s *session) promptSNI() (string, error) {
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

func (s *session) promptIPv4(label string) (string, error) {
	for {
		raw, err := s.readLine(label + ": ")
		if err != nil {
			return "", err
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
			s.printf("Invalid IPv4 address %q.\n", raw)
			continue
		}
		return addr.String(), nil
	}
}

func (s *session) promptIPv6(label string) (string, error) {
	for {
		raw, err := s.readLine(label + ": ")
		if err != nil {
			return "", err
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() {
			s.printf("Invalid IPv6 address %q.\n", raw)
			continue
		}
		return addr.String(), nil
	}
}

func (s *session) promptChoice(label, def string, allowed []string) (string, error) {
	for {
		prompt := label + ": "
		if def != "" {
			prompt = fmt.Sprintf("%s [%s]: ", label, def)
		}
		raw, err := s.readLine(prompt)
		if err != nil {
			return "", err
		}
		if raw == "" && def != "" {
			raw = def
		}
		choice := strings.ToLower(raw)
		for _, opt := range allowed {
			if choice == opt {
				return choice, nil
			}
		}
		s.printf("Invalid choice %q (expected one of: %s).\n", raw, strings.Join(allowed, ", "))
	}
}

func (s *session) promptBool(label string, def bool) (bool, error) {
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

func (s *session) promptIntRange(label string, def, minVal, maxVal int) (int, error) {
	for {
		raw, err := s.readLine(fmt.Sprintf("%s [%d]: ", label, def))
		if err != nil {
			return 0, err
		}
		if raw == "" {
			return def, nil
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < minVal || n > maxVal {
			s.printf("Value must be an integer between %d and %d.\n", minVal, maxVal)
			continue
		}
		return n, nil
	}
}

func (s *session) promptDurationMin(label string, def, minVal time.Duration) (time.Duration, error) {
	for {
		raw, err := s.readLine(fmt.Sprintf("%s [%s]: ", label, def))
		if err != nil {
			return 0, err
		}
		if raw == "" {
			return def, nil
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			s.printf("Invalid duration %q (use Go duration syntax such as 20m or 45m).\n", raw)
			continue
		}
		if d < minVal {
			s.printf("Duration must be >= %s.\n", minVal)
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

func parsePort(raw string) (uint16, error) {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %q must be an integer in [1, 65535]", raw)
	}
	return uint16(p), nil
}

func parseBridgeEndpoint(raw string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("must be literal IP:port (%w)", err)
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
