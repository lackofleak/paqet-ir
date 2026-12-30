//go:build linux

package doctor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/stealth/desync"
	"paqet/internal/stealth/record"
)

// Status represents the outcome severity of a single diagnostic check.
type Status string

const (
	StatusPass Status = "PASS"
	StatusWarn Status = "WARN"
	StatusFail Status = "FAIL"
)

const (
	defaultProbeTimeout   = 5 * time.Second
	certWarnExpiryWindow  = 14 * 24 * time.Hour
	ipv4HeaderHeadroom    = 40 // IPv4 (20B) + TCP (20B)
	ipv6HeaderHeadroom    = 60 // IPv6 (40B) + TCP (20B)
	checkNameOSPrivs      = "OS & Privileges"
	checkNameConfigSec    = "Config & Security"
	checkNameNetOffloads  = "Network Discovery & NIC Offloads"
	checkNameTLSFallback  = "TLS Certificate, SNI & Fallback"
	checkNamePortConflict   = "Port Conflict Audit"
	checkNameFirewall       = "Firewall Audit"
	checkNameLiveProbe      = "Active Live Probe"
	checkNameEvadeAFPacket  = "Evade: AF_PACKET TPACKET_V3"
	checkNameEvadeCrypto    = "Evade: Hardware Crypto Acceleration"
	checkNameEvadeRSTGuard  = "Evade: Kernel RST Guard"
	checkNameEvadeDesync    = "Evade: Anti-DPI Desync Strategies"
	checkNameEvadeMultiPath = "Evade: Dual-Stack & IPv6 /64 Multi-Path"
)

// CheckResult is a single structured diagnostic finding with optional details and remediation.
type CheckResult struct {
	Name        string `json:"name"`
	Status      Status `json:"status"`
	Summary     string `json:"summary"`
	Details     string `json:"details,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// EvadeReadiness summarizes v3.0 S-Tier evasion capabilities for JSON consumers of `doctor --evade`.
type EvadeReadiness struct {
	AFPacketReady    bool     `json:"af_packet_ready"`
	CapNetRaw        bool     `json:"cap_net_raw"`
	HardwareAES      bool     `json:"hardware_aes"`
	PreferredCipher  string   `json:"preferred_cipher"`
	KernelRelease    string   `json:"kernel_release,omitempty"`
	EBPFTCXReady     bool     `json:"ebpf_tcx_ready"`
	RSTGuardBackend  string   `json:"rst_guard_backend"`
	DesyncStrategies []string `json:"desync_strategies"`
	ConfiguredDesync string   `json:"configured_desync,omitempty"`
	DualStackReady   bool     `json:"dual_stack_ready"`
	IPv6Slash64Ready bool     `json:"ipv6_slash64_ready"`
	MultiPathReady   bool     `json:"multipath_ready"`
}

// Report aggregates all check outcomes for a single paqet-ir instance.
type Report struct {
	Instance string          `json:"instance"`
	Role     string          `json:"role"`
	Passed   int             `json:"passed"`
	Warned   int             `json:"warned"`
	Failed   int             `json:"failed"`
	Checks   []CheckResult   `json:"checks"`
	Evade    *EvadeReadiness `json:"evade,omitempty"`
}

// HasFailures reports whether any diagnostic check returned FAIL.
func (r *Report) HasFailures() bool {
	if r == nil {
		return false
	}
	if r.Failed > 0 {
		return true
	}
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			return true
		}
	}
	return false
}

// FormatText renders a human-readable diagnostic summary suitable for terminal output.
func (r *Report) FormatText() string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "paqet-ir doctor — instance=%s role=%s\n", r.Instance, r.Role)
	b.WriteString(strings.Repeat("-", 64))
	b.WriteByte('\n')
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "[%-4s] %s: %s\n", c.Status, c.Name, c.Summary)
		if strings.TrimSpace(c.Details) != "" {
			for _, line := range strings.Split(strings.TrimSpace(c.Details), "\n") {
				fmt.Fprintf(&b, "       %s\n", line)
			}
		}
		if strings.TrimSpace(c.Remediation) != "" {
			fmt.Fprintf(&b, "       Remediation: %s\n", strings.TrimSpace(c.Remediation))
		}
	}
	b.WriteString(strings.Repeat("-", 64))
	b.WriteByte('\n')
	fmt.Fprintf(&b, "Summary: %d passed, %d warned, %d failed\n", r.Passed, r.Warned, r.Failed)
	return b.String()
}

// FormatJSON marshals the diagnostic report as indented UTF-8 JSON.
func (r *Report) FormatJSON() ([]byte, error) {
	if r == nil {
		return nil, errors.New("doctor: report is nil")
	}
	out := *r
	if out.Checks == nil {
		out.Checks = []CheckResult{}
	}
	return json.MarshalIndent(out, "", "  ")
}

func (r *Report) addCheck(c CheckResult) {
	r.Checks = append(r.Checks, c)
	switch c.Status {
	case StatusPass:
		r.Passed++
	case StatusWarn:
		r.Warned++
	case StatusFail:
		r.Failed++
	}
}

// FirewallVerifier decouples doctor from internal/firewall so callers can inject
// live nftables/iptables verification without creating import cycles.
type FirewallVerifier interface {
	VerifyApplied(ctx context.Context, cfg *irconfig.Config) (applied bool, detail string, err error)
}

// LiveProber executes an optional active connectivity / TLS 1.3 handshake + RST-leak check.
type LiveProber interface {
	Probe(ctx context.Context, cfg *irconfig.Config, snap *netdisc.LinkSnapshot) (rtt time.Duration, rstLeaks uint64, detail string, err error)
}

// PrivilegesInfo describes the current process UID and Linux effective capabilities.
type PrivilegesInfo struct {
	EffectiveUID int
	CapEff       uint64
	HasCapEff    bool
}

// HasNetRaw reports whether the process effectively holds CAP_NET_RAW.
func (p PrivilegesInfo) HasNetRaw() bool {
	if p.HasCapEff {
		return (p.CapEff & (uint64(1) << unix.CAP_NET_RAW)) != 0
	}
	return p.EffectiveUID == 0
}

// HasNetAdmin reports whether the process effectively holds CAP_NET_ADMIN.
func (p PrivilegesInfo) HasNetAdmin() bool {
	if p.HasCapEff {
		return (p.CapEff & (uint64(1) << unix.CAP_NET_ADMIN)) != 0
	}
	return p.EffectiveUID == 0
}

// HasBPF reports whether the process effectively holds CAP_BPF.
func (p PrivilegesInfo) HasBPF() bool {
	if p.HasCapEff {
		return (p.CapEff & (uint64(1) << unix.CAP_BPF)) != 0
	}
	return p.EffectiveUID == 0
}

// HasPerfmon reports whether the process effectively holds CAP_PERFMON.
func (p PrivilegesInfo) HasPerfmon() bool {
	if p.HasCapEff {
		return (p.CapEff & (uint64(1) << unix.CAP_PERFMON)) != 0
	}
	return p.EffectiveUID == 0
}

// HasSysAdmin reports whether the process effectively holds CAP_SYS_ADMIN.
func (p PrivilegesInfo) HasSysAdmin() bool {
	if p.HasCapEff {
		return (p.CapEff & (uint64(1) << unix.CAP_SYS_ADMIN)) != 0
	}
	return p.EffectiveUID == 0
}

// NICOffloadInfo holds GRO/GSO/TSO feature states for a single Linux network interface.
type NICOffloadInfo struct {
	Interface string
	GRO       string // "on", "off", or "unknown"
	GSO       string // "on", "off", or "unknown"
	TSO       string // "on", "off", or "unknown"
}

// ListeningSocket represents an active listening TCP or bound UDP socket on the host.
type ListeningSocket struct {
	Protocol string         // "tcp" or "udp"
	Addr     netip.AddrPort // Unmapped IPv4 or IPv6 local endpoint
	Inode    uint64         // Linux procfs socket inode (0 if unavailable)
	PID      int            // Owning process PID (0 if unknown)
	Process  string         // Owning process name (e.g. "paqet-ir", empty if unknown)
}

// SystemInspector abstracts Linux OS, capability, AF_PACKET, netdisc, offload, TLS,
// socket, and dial probes so every check is unit-testable without root or live network.
type SystemInspector interface {
	KernelRelease() (string, error)
	Privileges() (PrivilegesInfo, error)
	CheckAFPacket() (string, error)
	DiscoverNetwork(ctx context.Context, opts netdisc.Options) (netdisc.LinkSnapshot, error)
	NICOffloads(iface string) (NICOffloadInfo, error)
	LoadX509KeyPair(certFile, keyFile string) (tls.Certificate, error)
	DialTCP(ctx context.Context, addr string) error
	ListeningSockets() ([]ListeningSocket, error)
	Now() time.Time
}

// Options configures a doctor diagnostic run. All fields are optional; nil probes
// default to live Linux host inspection.
type Options struct {
	Live        bool
	Evade       bool
	Timeout     time.Duration
	Firewall    FirewallVerifier
	LiveProbe   LiveProber
	Sys         SystemInspector
	HardwareAES *bool // Optional test override for record.HasHardwareAES()
}

// Run executes the preflight diagnostic suite against cfg and returns a structured Report.
// When opts.Evade is true, cfg may be nil to execute host-level S-Tier evasion readiness checks.
func Run(ctx context.Context, cfg *irconfig.Config, opts Options) (*Report, error) {
	if cfg == nil && !opts.Evade {
		return nil, errors.New("doctor: config must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}

	sys := opts.Sys
	if sys == nil {
		sys = NewLinuxSystemInspector()
	}

	if cfg == nil {
		rep := &Report{
			Instance: "host",
			Role:     "evade",
			Checks:   make([]CheckResult, 0, 5),
		}
		discCtx, cancel := context.WithTimeout(ctx, timeout)
		snapVal, discErr := sys.DiscoverNetwork(discCtx, netdisc.Options{Mode: irconfig.ModeDual})
		cancel()
		var snap *netdisc.LinkSnapshot
		if discErr == nil {
			s := snapVal.Clone()
			snap = &s
		}
		appendEvadeChecks(cfg, snap, discErr, sys, opts, rep)
		return rep, nil
	}

	rep := &Report{
		Instance: cfg.Instance,
		Role:     cfg.Role,
		Checks:   make([]CheckResult, 0, 12),
	}

	// 1. OS & Privileges
	rep.addCheck(checkOSAndPrivileges(sys))

	// 2. Config & Security
	rep.addCheck(checkConfigAndSecurity(cfg))

	// 3. Network Discovery & NIC Offloads
	netRes, snap := checkNetworkAndOffloads(ctx, cfg, sys, timeout)
	rep.addCheck(netRes)

	// 4. TLS Certificate, SNI & Fallback (Kharej)
	rep.addCheck(checkTLSAndFallback(ctx, cfg, sys, timeout))

	// 5. Port Conflict Audit
	rep.addCheck(checkPortConflicts(cfg, snap, sys))

	// 6. Firewall Audit
	rep.addCheck(checkFirewall(ctx, cfg, opts.Firewall, timeout))

	// 7. Optional Active Probe (--live)
	if opts.Live {
		prober := opts.LiveProbe
		if prober == nil {
			prober = NewDefaultLiveProber()
		}
		rep.addCheck(checkLiveProbe(ctx, cfg, snap, prober, timeout))
	}

	// 8. Optional S-Tier Evasion Readiness (--evade)
	if opts.Evade {
		appendEvadeChecks(cfg, snap, nil, sys, opts, rep)
	}

	return rep, nil
}

func checkOSAndPrivileges(sys SystemInspector) CheckResult {
	var details []string
	var failures []string
	var warnings []string
	var remediations []string

	kernel, kErr := sys.KernelRelease()
	if kErr != nil {
		warnings = append(warnings, fmt.Sprintf("unable to determine Linux kernel version: %v", kErr))
	} else {
		details = append(details, fmt.Sprintf("kernel=%s", strings.TrimSpace(kernel)))
	}

	priv, pErr := sys.Privileges()
	if pErr != nil {
		failures = append(failures, fmt.Sprintf("failed to inspect process privileges: %v", pErr))
		remediations = append(remediations, "Ensure /proc/self/status is readable and run with CAP_NET_RAW + CAP_NET_ADMIN.")
	} else {
		hasRaw := priv.HasNetRaw()
		hasAdmin := priv.HasNetAdmin()
		if priv.HasCapEff {
			details = append(details, fmt.Sprintf("euid=%d CapEff=0x%016x CAP_NET_RAW=%t CAP_NET_ADMIN=%t",
				priv.EffectiveUID, priv.CapEff, hasRaw, hasAdmin))
		} else {
			details = append(details, fmt.Sprintf("euid=%d CAP_NET_RAW=%t CAP_NET_ADMIN=%t",
				priv.EffectiveUID, hasRaw, hasAdmin))
		}
		var missing []string
		if !hasRaw {
			missing = append(missing, "CAP_NET_RAW")
		}
		if !hasAdmin {
			missing = append(missing, "CAP_NET_ADMIN")
		}
		if len(missing) > 0 {
			failures = append(failures, fmt.Sprintf("missing required Linux capabilities: %s", strings.Join(missing, ", ")))
			remediations = append(remediations,
				"Run as root, grant capabilities via 'setcap cap_net_raw,cap_net_admin,cap_bpf,cap_perfmon=eip /usr/local/bin/paqet-ir', or use systemd AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_BPF CAP_PERFMON.")
		}
	}

	afInfo, afErr := sys.CheckAFPacket()
	if afErr != nil {
		failures = append(failures, fmt.Sprintf("AF_PACKET (TPACKET_V3) unavailable: %v", afErr))
		remediations = append(remediations, "Ensure Linux kernel >= 3.2 with CONFIG_PACKET=y and CAP_NET_RAW capability (pure-Go AF_PACKET requires no libpcap).")
	} else {
		details = append(details, fmt.Sprintf("af_packet=%s", afInfo))
	}

	if len(failures) > 0 {
		return CheckResult{
			Name:        checkNameOSPrivs,
			Status:      StatusFail,
			Summary:     strings.Join(failures, "; "),
			Details:     strings.Join(details, "; "),
			Remediation: strings.Join(dedupeStrings(remediations), " "),
		}
	}
	if len(warnings) > 0 {
		return CheckResult{
			Name:        checkNameOSPrivs,
			Status:      StatusWarn,
			Summary:     strings.Join(warnings, "; "),
			Details:     strings.Join(details, "; "),
			Remediation: "Verify /proc filesystem is mounted.",
		}
	}
	return CheckResult{
		Name:    checkNameOSPrivs,
		Status:  StatusPass,
		Summary: fmt.Sprintf("Linux %s, CAP_NET_RAW+CAP_NET_ADMIN present, AF_PACKET TPACKET_V3 ready", strings.TrimSpace(kernel)),
		Details: strings.Join(details, "; "),
	}
}

func checkConfigAndSecurity(cfg *irconfig.Config) CheckResult {
	var failures []string
	var warnings []string
	var remediations []string

	if err := cfg.Validate(); err != nil {
		failures = append(failures, err.Error())
		remediations = append(remediations, "Fix configuration validation errors in your paqet-ir YAML file.")
	}

	// Explicitly verify status.listen loopback invariant even if Validate() already ran.
	if cfg.Status.Enabled {
		if err := verifyLoopbackEndpoint(cfg.Status.Listen); err != nil {
			msg := fmt.Sprintf("status.listen %q is not strictly loopback: %v", cfg.Status.Listen, err)
			if !containsSubstring(failures, "status.listen") {
				failures = append(failures, msg)
			}
			remediations = append(remediations, "Bind status.listen strictly to a loopback IP (e.g., 127.0.0.1:<port> or [::1]:<port>).")
		}
	}

	for _, w := range cfg.Warnings() {
		warnings = append(warnings, w)
	}

	if cfg.Role == irconfig.RoleKharej {
		if len(cfg.AllowedTargets) == 0 {
			warnings = append(warnings, "kharej allowed_targets is empty; explicitly pin allowed loopback targets to lock down dial security")
			remediations = append(remediations, "Populate allowed_targets with exact loopback IP:port entries (e.g., 127.0.0.1:<port>).")
		} else {
			for i, t := range cfg.AllowedTargets {
				if err := verifyLoopbackEndpoint(t); err != nil {
					// cfg.Warnings() already flags non-loopback allowed_targets; ensure remediation is included.
					msg := fmt.Sprintf("allowed_targets[%d] %q is non-loopback", i, t)
					if !containsSubstring(warnings, fmt.Sprintf("allowed_targets[%d]", i)) {
						warnings = append(warnings, msg)
					}
					remediations = append(remediations, "Restrict kharej allowed_targets to loopback addresses (127.0.0.1 or ::1).")
				}
			}
		}
	}

	if len(failures) > 0 {
		return CheckResult{
			Name:        checkNameConfigSec,
			Status:      StatusFail,
			Summary:     "Configuration validation or security check failed",
			Details:     strings.Join(failures, "\n"),
			Remediation: strings.Join(dedupeStrings(remediations), " "),
		}
	}
	if len(warnings) > 0 {
		rem := strings.Join(dedupeStrings(remediations), " ")
		if rem == "" {
			rem = "Review configuration warnings and prefer loopback bindings with DSCP=0."
		}
		return CheckResult{
			Name:        checkNameConfigSec,
			Status:      StatusWarn,
			Summary:     fmt.Sprintf("Config valid with %d security/operational warning(s)", len(warnings)),
			Details:     strings.Join(warnings, "\n"),
			Remediation: rem,
		}
	}

	statusNote := "status endpoint disabled"
	if cfg.Status.Enabled {
		statusNote = fmt.Sprintf("status=%s (loopback)", cfg.Status.Listen)
	}
	detail := fmt.Sprintf("mode=%s stealth=%s profile=%s %s", cfg.Network.Mode, cfg.Stealth.Mode, cfg.Transport.Profile, statusNote)
	if cfg.Role == irconfig.RoleKharej {
		detail += fmt.Sprintf(" allowed_targets=%d (loopback-locked)", len(cfg.AllowedTargets))
	}
	return CheckResult{
		Name:    checkNameConfigSec,
		Status:  StatusPass,
		Summary: "Configuration valid and security invariants satisfied",
		Details: detail,
	}
}

func checkNetworkAndOffloads(
	ctx context.Context,
	cfg *irconfig.Config,
	sys SystemInspector,
	timeout time.Duration,
) (CheckResult, *netdisc.LinkSnapshot) {
	discCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	mode := strings.TrimSpace(cfg.Network.Mode)
	if mode == "" {
		mode = irconfig.ModeDual
	}

	snap, err := sys.DiscoverNetwork(discCtx, netdisc.Options{
		Interface: cfg.Network.Interface,
		Mode:      mode,
		LocalIPv4: cfg.Network.LocalIPv4,
		LocalIPv6: cfg.Network.LocalIPv6,
		PeerIPv4:  cfg.Network.PeerIPv4,
		PeerIPv6:  cfg.Network.PeerIPv6,
	})
	if err != nil {
		return CheckResult{
			Name:        checkNameNetOffloads,
			Status:      StatusFail,
			Summary:     fmt.Sprintf("Network discovery failed: %v", err),
			Remediation: "Verify default IPv4/IPv6 routes, gateway ARP/NDP reachability, and network.interface setting.",
		}, nil
	}

	var details []string
	var warnings []string
	var failures []string
	var remediations []string

	// Validate required address families per configured mode.
	switch mode {
	case irconfig.ModeIPv4:
		if snap.IPv4 == nil {
			failures = append(failures, "IPv4 default route/gateway not discovered")
			remediations = append(remediations, "Ensure an IPv4 default route and reachable gateway exist.")
		}
	case irconfig.ModeIPv6:
		if snap.IPv6 == nil {
			failures = append(failures, "IPv6 default route/gateway not discovered")
			remediations = append(remediations, "Ensure an IPv6 default route and reachable gateway exist.")
		}
	case irconfig.ModeDual:
		if snap.IPv4 == nil && snap.IPv6 == nil {
			failures = append(failures, "neither IPv4 nor IPv6 default route discovered")
			remediations = append(remediations, "Verify host routing tables and network interface state.")
		} else if snap.IPv4 == nil {
			warnings = append(warnings, "dual mode enabled, but IPv4 route/gateway was not resolved (IPv4 failover unavailable)")
			remediations = append(remediations, "Verify IPv4 default route or switch network.mode to \"ipv6\".")
		} else if snap.IPv6 == nil {
			warnings = append(warnings, "dual mode enabled, but IPv6 route/gateway was not resolved (IPv6 path unavailable)")
			remediations = append(remediations, "Verify IPv6 default route/RA or switch network.mode to \"ipv4\".")
		}
	}

	if snap.IPv4 != nil {
		inspectFamily(snap.IPv4, "IPv4", cfg.Network.MTUIPv4, ipv4HeaderHeadroom, &details, &warnings, &failures, &remediations)
	}
	if snap.IPv6 != nil {
		inspectFamily(snap.IPv6, "IPv6", cfg.Network.MTUIPv6, ipv6HeaderHeadroom, &details, &warnings, &failures, &remediations)
		if strings.TrimSpace(cfg.Network.IPv6RotationCIDR) != "" && snap.IPv6.PrefixLen > 0 && !snap.IPv6.SupportsIPv6Rotation() {
			warnings = append(warnings, fmt.Sprintf("network.ipv6_rotation_cidr %q is set, but local IPv6 address is /%d (not a routed /64)",
				cfg.Network.IPv6RotationCIDR, snap.IPv6.PrefixLen))
			remediations = append(remediations, "Leave network.ipv6_rotation_cidr empty on single-host /128 IPv6 interfaces.")
		}
	}

	if snap.IPv4 != nil && snap.IPv6 != nil && snap.IPv4.InterfaceName != "" && snap.IPv6.InterfaceName != "" &&
		snap.IPv4.InterfaceName != snap.IPv6.InterfaceName {
		details = append(details, fmt.Sprintf("split-NIC dual-stack detected: IPv4=%s IPv6=%s",
			snap.IPv4.InterfaceName, snap.IPv6.InterfaceName))
	}

	// Inspect GRO/GSO/TSO offload status across all discovered NICs (informational/PASS).
	ifaces := collectInterfaces(&snap)
	for _, ifName := range ifaces {
		off, offErr := sys.NICOffloads(ifName)
		if offErr != nil {
			details = append(details, fmt.Sprintf("offloads(%s): unavailable (%v); GRO-safe deframer active", ifName, offErr))
			continue
		}
		details = append(details, fmt.Sprintf("offloads(%s): GRO=%s GSO=%s TSO=%s (GRO-safe deframer active)",
			ifName, normalizeOffload(off.GRO), normalizeOffload(off.GSO), normalizeOffload(off.TSO)))
	}

	snapCopy := snap.Clone()
	if len(failures) > 0 {
		return CheckResult{
			Name:        checkNameNetOffloads,
			Status:      StatusFail,
			Summary:     strings.Join(failures, "; "),
			Details:     strings.Join(details, "\n"),
			Remediation: strings.Join(dedupeStrings(remediations), " "),
		}, &snapCopy
	}
	if len(warnings) > 0 {
		return CheckResult{
			Name:        checkNameNetOffloads,
			Status:      StatusWarn,
			Summary:     strings.Join(warnings, "; "),
			Details:     strings.Join(details, "\n"),
			Remediation: strings.Join(dedupeStrings(remediations), " "),
		}, &snapCopy
	}

	var resolved []string
	if snap.IPv4 != nil {
		resolved = append(resolved, fmt.Sprintf("IPv4(%s)", snap.IPv4.InterfaceName))
	}
	if snap.IPv6 != nil {
		resolved = append(resolved, fmt.Sprintf("IPv6(%s)", snap.IPv6.InterfaceName))
	}
	return CheckResult{
		Name:    checkNameNetOffloads,
		Status:  StatusPass,
		Summary: fmt.Sprintf("Routes, gateway MACs, MTUs, and NIC offloads OK [%s] (GRO-safe deframer active)", strings.Join(resolved, ", ")),
		Details: strings.Join(details, "\n"),
	}, &snapCopy
}

func inspectFamily(
	fam *netdisc.FamilyInfo,
	label string,
	cfgMTU int,
	headerHeadroom int,
	details *[]string,
	warnings *[]string,
	failures *[]string,
	remediations *[]string,
) {
	localStr := fam.LocalIP.String()
	if fam.PrefixLen > 0 {
		localStr = fmt.Sprintf("%s/%d", fam.LocalIP, fam.PrefixLen)
	}
	line := fmt.Sprintf("%s: nic=%s local=%s gw=%s gw_mac=%s link_mtu=%d",
		label, fam.InterfaceName, localStr, fam.GatewayIP, fam.GatewayMAC, fam.MTU)
	if fam.RouteMTU > 0 {
		line += fmt.Sprintf(" route_mtu=%d", fam.RouteMTU)
	}
	if cfgMTU > 0 {
		line += fmt.Sprintf(" cfg_mtu=%d", cfgMTU)
	}
	*details = append(*details, line)

	if !isUsableMAC(fam.GatewayMAC) {
		*failures = append(*failures, fmt.Sprintf("%s gateway MAC for %s on %s is missing or invalid", label, fam.GatewayIP, fam.InterfaceName))
		*remediations = append(*remediations, fmt.Sprintf("Verify L2 ARP/NDP reachability to %s gateway %s on %s.", label, fam.GatewayIP, fam.InterfaceName))
	}

	mtuField := "network.mtu_ipv4"
	safeDefault := irconfig.DefaultMTUIPv4
	if label == "IPv6" {
		mtuField = "network.mtu_ipv6"
		safeDefault = irconfig.DefaultMTUIPv6
	}

	if fam.MTU > 0 && cfgMTU > 0 {
		if cfgMTU > fam.MTU {
			*failures = append(*failures, fmt.Sprintf("%s configured %s (%d) exceeds interface %s link MTU (%d)",
				label, mtuField, cfgMTU, fam.InterfaceName, fam.MTU))
			*remediations = append(*remediations, fmt.Sprintf("Lower %s below %s link MTU (e.g., <= %d).",
				mtuField, fam.InterfaceName, minInt(safeDefault, fam.MTU-headerHeadroom)))
		} else if cfgMTU > fam.MTU-headerHeadroom {
			*warnings = append(*warnings, fmt.Sprintf("%s configured %s (%d) leaves < %dB header headroom on %s link MTU (%d)",
				label, mtuField, cfgMTU, headerHeadroom, fam.InterfaceName, fam.MTU))
			*remediations = append(*remediations, fmt.Sprintf("Lower %s to <= %d for safe single-segment framing.",
				mtuField, fam.MTU-headerHeadroom))
		}
	}

	if fam.RouteMTU > 0 && fam.MTU > 0 {
		if fam.RouteMTU > fam.MTU {
			*warnings = append(*warnings, fmt.Sprintf("%s route/RA advertises jumbo MTU %d exceeding %s link MTU %d",
				label, fam.RouteMTU, fam.InterfaceName, fam.MTU))
			*remediations = append(*remediations, fmt.Sprintf("Keep %s capped at <= %d (currently %d) to avoid PMTUD blackholing from jumbo RA MTU.",
				mtuField, safeDefault, cfgMTU))
		} else if cfgMTU > 0 && cfgMTU > fam.RouteMTU {
			*warnings = append(*warnings, fmt.Sprintf("%s configured %s (%d) exceeds route MTU (%d) on %s",
				label, mtuField, cfgMTU, fam.RouteMTU, fam.InterfaceName))
			*remediations = append(*remediations, fmt.Sprintf("Lower %s to <= %d.", mtuField, fam.RouteMTU-headerHeadroom))
		}
	}
}

func checkTLSAndFallback(ctx context.Context, cfg *irconfig.Config, sys SystemInspector, timeout time.Duration) CheckResult {
	if cfg.Role != irconfig.RoleKharej {
		return CheckResult{
			Name:    checkNameTLSFallback,
			Status:  StatusPass,
			Summary: fmt.Sprintf("Skipped (not applicable for %s role)", cfg.Role),
		}
	}

	var details []string
	var warnings []string
	var failures []string
	var remediations []string

	certFile := strings.TrimSpace(cfg.Stealth.CertFile)
	keyFile := strings.TrimSpace(cfg.Stealth.KeyFile)

	if cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK && certFile == "" && keyFile == "" {
		return CheckResult{
			Name:    checkNameTLSFallback,
			Status:  StatusPass,
			Summary: "Skipped (stealth.mode=stateless_psk does not require TLS certificate)",
		}
	}

	if certFile == "" || keyFile == "" {
		failures = append(failures, "stealth.cert_file and stealth.key_file are required for kharej role")
		remediations = append(remediations, "Configure readable PEM cert_file and key_file paths in stealth config.")
	} else {
		cert, err := sys.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			failures = append(failures, fmt.Sprintf("failed to load TLS keypair (%s / %s): %v", certFile, keyFile, err))
			rem := "Verify cert_file and key_file exist, are readable by the paqet-ir user, and contain matching PEM certificate and private key."
			if strings.HasPrefix(certFile, "/root/") || strings.HasPrefix(certFile, "/home/") ||
				strings.HasPrefix(keyFile, "/root/") || strings.HasPrefix(keyFile, "/home/") {
				rem += " If running under systemd ProtectHome=true, ensure ReadOnlyPaths= grants access or copy certs outside /root and /home."
			}
			remediations = append(remediations, rem)
		} else {
			leaf := cert.Leaf
			if leaf == nil && len(cert.Certificate) > 0 {
				leaf, err = x509.ParseCertificate(cert.Certificate[0])
			}
			if err != nil || leaf == nil {
				failures = append(failures, fmt.Sprintf("failed to parse X.509 leaf certificate: %v", err))
				remediations = append(remediations, "Verify cert_file contains a valid PEM-encoded X.509 certificate.")
			} else {
				now := sys.Now()
				remaining := leaf.NotAfter.Sub(now)
				details = append(details, fmt.Sprintf("subject=%q sans=%v not_before=%s not_after=%s",
					leaf.Subject.CommonName, leaf.DNSNames,
					leaf.NotBefore.UTC().Format(time.RFC3339),
					leaf.NotAfter.UTC().Format(time.RFC3339)))

				switch {
				case now.Before(leaf.NotBefore):
					failures = append(failures, fmt.Sprintf("certificate is not yet valid (not_before=%s)", leaf.NotBefore.UTC().Format(time.RFC3339)))
					remediations = append(remediations, "Check host clock synchronization (NTP/chrony) and certificate validity window.")
				case !now.Before(leaf.NotAfter):
					failures = append(failures, fmt.Sprintf("certificate expired on %s", leaf.NotAfter.UTC().Format(time.RFC3339)))
					remediations = append(remediations, "Renew the TLS certificate (e.g., via ACME/Caddy) before starting paqet-ir.")
				case remaining < certWarnExpiryWindow:
					days := int(remaining.Hours() / 24)
					warnings = append(warnings, fmt.Sprintf("certificate expires in %d day(s) (< 14 days remaining)", days))
					remediations = append(remediations, "Verify automatic TLS certificate renewal (ACME/Caddy) is active.")
				}

				sni := strings.TrimSpace(cfg.Stealth.SNI)
				if sni == "" {
					failures = append(failures, "stealth.sni is empty")
					remediations = append(remediations, "Set stealth.sni to a domain matching the certificate SAN.")
				} else if err := leaf.VerifyHostname(sni); err != nil {
					failures = append(failures, fmt.Sprintf("stealth.sni %q does not match certificate SAN/CN: %v", sni, err))
					remediations = append(remediations, fmt.Sprintf("Update stealth.sni to match certificate SANs %v or provision a certificate covering %q.", leaf.DNSNames, sni))
				} else {
					details = append(details, fmt.Sprintf("sni=%q matches certificate", sni))
				}
			}
		}
	}

	fallback := strings.TrimSpace(cfg.Stealth.FallbackAddr)
	if fallback != "" {
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		dialErr := sys.DialTCP(dialCtx, fallback)
		cancel()
		if dialErr != nil {
			warnings = append(warnings, fmt.Sprintf("fallback_addr %q is not TCP-reachable: %v", fallback, dialErr))
			remediations = append(remediations, fmt.Sprintf("Ensure the decoy service is listening on %s or clear stealth.fallback_addr to use built-in HTTP 404 fallback.", fallback))
		} else {
			details = append(details, fmt.Sprintf("fallback_addr=%s reachable", fallback))
		}
	} else {
		details = append(details, "fallback_addr=none (built-in TLS 404 fallback)")
	}

	if len(failures) > 0 {
		return CheckResult{
			Name:        checkNameTLSFallback,
			Status:      StatusFail,
			Summary:     strings.Join(failures, "; "),
			Details:     strings.Join(details, "\n"),
			Remediation: strings.Join(dedupeStrings(remediations), " "),
		}
	}
	if len(warnings) > 0 {
		return CheckResult{
			Name:        checkNameTLSFallback,
			Status:      StatusWarn,
			Summary:     strings.Join(warnings, "; "),
			Details:     strings.Join(details, "\n"),
			Remediation: strings.Join(dedupeStrings(remediations), " "),
		}
	}

	return CheckResult{
		Name:    checkNameTLSFallback,
		Status:  StatusPass,
		Summary: fmt.Sprintf("TLS certificate valid for SNI %q", cfg.Stealth.SNI),
		Details: strings.Join(details, "\n"),
	}
}

func checkPortConflicts(cfg *irconfig.Config, snap *netdisc.LinkSnapshot, sys SystemInspector) CheckResult {
	sockets, err := sys.ListeningSockets()
	if err != nil {
		return CheckResult{
			Name:        checkNamePortConflict,
			Status:      StatusWarn,
			Summary:     fmt.Sprintf("Unable to inspect listening sockets: %v", err),
			Remediation: "Ensure /proc/net/tcp, /proc/net/tcp6, /proc/net/udp, and /proc/net/udp6 are readable.",
		}
	}

	var failures []string
	var warnings []string
	var details []string
	var remediations []string

	// 1. Check forwards[].listen
	for _, f := range cfg.Forwards {
		proto := strings.ToLower(strings.TrimSpace(f.Protocol))
		if proto == "" {
			proto = irconfig.ProtoTCP
		}
		target, parseErr := parseAddrPort(f.Listen)
		if parseErr != nil {
			continue
		}
		if conflict, hasConflict, selfSock, hasSelf := findSocketConflicts(sockets, proto, target); hasConflict {
			failures = append(failures, fmt.Sprintf("forward %q (%s %s) conflicts with existing listener %s %s%s",
				f.Name, proto, target, conflict.Protocol, conflict.Addr, formatConflictOwner(conflict)))
			remediations = append(remediations, fmt.Sprintf("Change forward %q listen address from %s to an unoccupied port or stop the conflicting process.", f.Name, target))
		} else if hasSelf {
			details = append(details, fmt.Sprintf("forward %q (%s %s): %s bound by running %s (%s)",
				f.Name, proto, target, selfSock.Addr, selfSock.Process, formatOwnerPID(selfSock.PID)))
		} else {
			details = append(details, fmt.Sprintf("forward %q (%s %s): free", f.Name, proto, target))
		}
	}

	// 2. Check status.listen when enabled
	if cfg.Status.Enabled && strings.TrimSpace(cfg.Status.Listen) != "" {
		if target, parseErr := parseAddrPort(cfg.Status.Listen); parseErr == nil {
			if conflict, hasConflict, selfSock, hasSelf := findSocketConflicts(sockets, irconfig.ProtoTCP, target); hasConflict {
				failures = append(failures, fmt.Sprintf("status.listen (tcp %s) conflicts with existing listener %s %s%s",
					target, conflict.Protocol, conflict.Addr, formatConflictOwner(conflict)))
				remediations = append(remediations, fmt.Sprintf("Change status.listen from %s to an unoccupied loopback port.", target))
			} else if hasSelf {
				details = append(details, fmt.Sprintf("status.listen (tcp %s): %s bound by running %s (%s)",
					target, selfSock.Addr, selfSock.Process, formatOwnerPID(selfSock.PID)))
			} else {
				details = append(details, fmt.Sprintf("status.listen (tcp %s): free", target))
			}
		}
	}

	// 3. On Kharej, warn if another process is listening publicly/wildcard on tunnel_port.
	if cfg.Role == irconfig.RoleKharej && cfg.Network.TunnelPort > 0 {
		var tunnelMatches []string
		var selfMatches []string
		for _, s := range sockets {
			if s.Protocol != irconfig.ProtoTCP || s.Addr.Port() != cfg.Network.TunnelPort {
				continue
			}
			addr := s.Addr.Addr()
			// Ignore loopback-only listeners (e.g., local Caddy/Xray fallback backend).
			if addr.IsLoopback() {
				continue
			}
			// Match wildcard binds (0.0.0.0 / ::), binds on discovered/configured local IPs,
			// or conservatively any non-loopback bind when link discovery did not run.
			hasLocalHint := snap != nil && (snap.IPv4 != nil || snap.IPv6 != nil)
			if addr.IsUnspecified() || matchesLocalIP(addr, cfg, snap) || !hasLocalHint {
				if isPaqetIRProcess(s.Process) {
					selfMatches = append(selfMatches, fmt.Sprintf("%s bound by running %s (%s)", s.Addr, s.Process, formatOwnerPID(s.PID)))
				} else {
					tunnelMatches = append(tunnelMatches, s.Addr.String()+formatConflictOwner(s))
				}
			}
		}
		if len(tunnelMatches) > 0 {
			sort.Strings(tunnelMatches)
			tunnelMatches = dedupeStrings(tunnelMatches)
			warnings = append(warnings, fmt.Sprintf("another process is already listening on tunnel_port %d (%s)",
				cfg.Network.TunnelPort, strings.Join(tunnelMatches, ", ")))
			remediations = append(remediations, fmt.Sprintf("Choose an unoccupied network.tunnel_port unless sharing port %d intentionally with a fallback/coexistence setup.", cfg.Network.TunnelPort))
		} else if len(selfMatches) > 0 {
			sort.Strings(selfMatches)
			selfMatches = dedupeStrings(selfMatches)
			details = append(details, fmt.Sprintf("tunnel_port (tcp/%d): %s", cfg.Network.TunnelPort, strings.Join(selfMatches, ", ")))
		} else {
			details = append(details, fmt.Sprintf("tunnel_port (tcp/%d): no public listener conflict", cfg.Network.TunnelPort))
		}
	}

	if len(failures) > 0 {
		if len(warnings) > 0 {
			details = append(details, warnings...)
		}
		return CheckResult{
			Name:        checkNamePortConflict,
			Status:      StatusFail,
			Summary:     strings.Join(failures, "; "),
			Details:     strings.Join(details, "\n"),
			Remediation: strings.Join(dedupeStrings(remediations), " "),
		}
	}
	if len(warnings) > 0 {
		return CheckResult{
			Name:        checkNamePortConflict,
			Status:      StatusWarn,
			Summary:     strings.Join(warnings, "; "),
			Details:     strings.Join(details, "\n"),
			Remediation: strings.Join(dedupeStrings(remediations), " "),
		}
	}

	return CheckResult{
		Name:    checkNamePortConflict,
		Status:  StatusPass,
		Summary: "No port conflicts detected",
		Details: strings.Join(details, "\n"),
	}
}

func checkFirewall(ctx context.Context, cfg *irconfig.Config, verifier FirewallVerifier, timeout time.Duration) CheckResult {
	inst := cfg.Instance
	if inst == "" {
		inst = "<instance>"
	}
	cfgHint := fmt.Sprintf("/etc/paqet-ir/%s.yaml", inst)
	nftTable := fmt.Sprintf("table inet paqet_ir_%s", inst)
	iptChain := fmt.Sprintf("PAQET_IR_%s", strings.ToUpper(strings.ReplaceAll(inst, "-", "_")))

	if verifier == nil {
		return CheckResult{
			Name:        checkNameFirewall,
			Status:      StatusWarn,
			Summary:     "Firewall verifier unavailable; rules not checked",
			Details:     fmt.Sprintf("Expected %s (nftables) or %s chain (iptables/ip6tables)", nftTable, iptChain),
			Remediation: fmt.Sprintf("Apply and verify firewall rules with 'paqet-ir fw apply -c %s'.", cfgHint),
		}
	}

	fwCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	applied, detail, err := verifier.VerifyApplied(fwCtx, cfg)
	if err != nil {
		det := err.Error()
		if strings.TrimSpace(detail) != "" {
			det = detail + "\n" + det
		}
		return CheckResult{
			Name:        checkNameFirewall,
			Status:      StatusFail,
			Summary:     "Firewall verification failed",
			Details:     det,
			Remediation: fmt.Sprintf("Check CAP_NET_ADMIN / nftables availability and run 'paqet-ir fw apply -c %s'.", cfgHint),
		}
	}

	if !applied {
		det := strings.TrimSpace(detail)
		if det == "" {
			det = fmt.Sprintf("Missing %s (nftables) and %s chain (iptables/ip6tables)", nftTable, iptChain)
		}
		return CheckResult{
			Name:        checkNameFirewall,
			Status:      StatusFail,
			Summary:     "Firewall NOTRACK and RST-drop rules are not applied",
			Details:     det,
			Remediation: fmt.Sprintf("Run 'paqet-ir fw apply -c %s' before starting the tunnel to prevent kernel TCP RST leaks.", cfgHint),
		}
	}

	det := strings.TrimSpace(detail)
	if det == "" {
		det = fmt.Sprintf("%s / %s verified active", nftTable, iptChain)
	}
	return CheckResult{
		Name:    checkNameFirewall,
		Status:  StatusPass,
		Summary: "Firewall NOTRACK and RST-drop rules applied",
		Details: det,
	}
}

func checkLiveProbe(
	ctx context.Context,
	cfg *irconfig.Config,
	snap *netdisc.LinkSnapshot,
	prober LiveProber,
	timeout time.Duration,
) CheckResult {
	inst := cfg.Instance
	if inst == "" {
		inst = "<instance>"
	}
	cfgHint := fmt.Sprintf("/etc/paqet-ir/%s.yaml", inst)

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rtt, rstLeaks, detail, err := prober.Probe(probeCtx, cfg, snap)
	if err != nil {
		summary := fmt.Sprintf("Active live probe failed: %v", err)
		if rstLeaks > 0 {
			summary = fmt.Sprintf("Active live probe failed with %d kernel RST leak(s): %v", rstLeaks, err)
		}
		return CheckResult{
			Name:        checkNameLiveProbe,
			Status:      StatusFail,
			Summary:     summary,
			Details:     strings.TrimSpace(detail),
			Remediation: fmt.Sprintf("Verify peer reachability, TLS 1.3 certificate/SNI, tunnel_port, and firewall rules ('paqet-ir fw apply -c %s').", cfgHint),
		}
	}

	if rstLeaks > 0 {
		return CheckResult{
			Name:        checkNameLiveProbe,
			Status:      StatusFail,
			Summary:     fmt.Sprintf("Detected %d kernel RST leak(s) during live probe (RTT %s)", rstLeaks, formatRTT(rtt)),
			Details:     strings.TrimSpace(detail),
			Remediation: fmt.Sprintf("Kernel is leaking TCP RSTs; apply NOTRACK + outbound RST DROP rules with 'paqet-ir fw apply -c %s'.", cfgHint),
		}
	}

	return CheckResult{
		Name:    checkNameLiveProbe,
		Status:  StatusPass,
		Summary: fmt.Sprintf("Live probe succeeded (RTT %s, 0 RST leaks)", formatRTT(rtt)),
		Details: strings.TrimSpace(detail),
	}
}

func verifyLoopbackEndpoint(endpoint string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("host %q is not a literal IP", host)
	}
	if !addr.IsLoopback() || addr.Is4In6() {
		return fmt.Errorf("IP %s is not loopback", addr)
	}
	return nil
}

func parseAddrPort(endpoint string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(endpoint))
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

func isPaqetIRProcess(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	return filepath.Base(trimmed) == "paqet-ir"
}

func formatOwnerPID(pid int) string {
	if pid > 0 {
		return fmt.Sprintf("pid=%d", pid)
	}
	return "pid=unknown"
}

func formatConflictOwner(s ListeningSocket) string {
	proc := strings.TrimSpace(s.Process)
	switch {
	case proc != "" && s.PID > 0:
		return fmt.Sprintf(" (process=%s pid=%d)", proc, s.PID)
	case proc != "":
		return fmt.Sprintf(" (process=%s)", proc)
	case s.PID > 0:
		return fmt.Sprintf(" (pid=%d)", s.PID)
	default:
		return ""
	}
}

func findSocketConflicts(sockets []ListeningSocket, proto string, target netip.AddrPort) (conflict ListeningSocket, hasConflict bool, self ListeningSocket, hasSelf bool) {
	for _, s := range sockets {
		if !socketConflicts(s, proto, target) {
			continue
		}
		if isPaqetIRProcess(s.Process) {
			if !hasSelf {
				self = s
				hasSelf = true
			}
			continue
		}
		return s, true, ListeningSocket{}, false
	}
	return ListeningSocket{}, false, self, hasSelf
}

func socketConflicts(sock ListeningSocket, proto string, target netip.AddrPort) bool {
	if sock.Protocol != proto || sock.Addr.Port() != target.Port() {
		return false
	}
	sAddr := sock.Addr.Addr().Unmap()
	tAddr := target.Addr().Unmap()
	if sAddr == tAddr {
		return true
	}
	// IPv4 wildcard (0.0.0.0) conflicts with any IPv4 bind on the same port.
	if sAddr.Is4() && sAddr.IsUnspecified() && tAddr.Is4() {
		return true
	}
	// IPv6 wildcard (::) conflicts with IPv6 and (under Linux dual-stack default) IPv4 binds on the same port.
	if sAddr.Is6() && sAddr.IsUnspecified() {
		return true
	}
	return false
}

func matchesLocalIP(addr netip.Addr, cfg *irconfig.Config, snap *netdisc.LinkSnapshot) bool {
	addr = addr.Unmap()
	if snap != nil {
		if snap.IPv4 != nil && snap.IPv4.LocalIP.IsValid() && snap.IPv4.LocalIP.Unmap() == addr {
			return true
		}
		if snap.IPv6 != nil && snap.IPv6.LocalIP.IsValid() && snap.IPv6.LocalIP.Unmap() == addr {
			return true
		}
	}
	for _, raw := range []string{cfg.Network.LocalIPv4, cfg.Network.LocalIPv6} {
		if parsed, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && parsed.Unmap() == addr {
			return true
		}
	}
	return false
}

func collectInterfaces(snap *netdisc.LinkSnapshot) []string {
	seen := make(map[string]struct{}, 2)
	var out []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if snap.IPv4 != nil {
		add(snap.IPv4.InterfaceName)
	}
	if snap.IPv6 != nil {
		add(snap.IPv6.InterfaceName)
	}
	if len(out) == 0 {
		add(snap.InterfaceName)
	}
	return out
}

func isUsableMAC(mac net.HardwareAddr) bool {
	if len(mac) != 6 {
		return false
	}
	allZero, allFF := true, true
	for _, b := range mac {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	return !allZero && !allFF
}

func normalizeOffload(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "" {
		return "unknown"
	}
	return s
}

func formatRTT(d time.Duration) string {
	if d <= 0 {
		return "0ms"
	}
	if d < time.Millisecond {
		return d.Round(time.Microsecond).String()
	}
	return d.Round(100 * time.Microsecond).String()
}

func containsSubstring(items []string, sub string) bool {
	for _, item := range items {
		if strings.Contains(item, sub) {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func appendEvadeChecks(
	cfg *irconfig.Config,
	snap *netdisc.LinkSnapshot,
	discErr error,
	sys SystemInspector,
	opts Options,
	rep *Report,
) {
	ev := &EvadeReadiness{}

	// 1. Pure-Go AF_PACKET TPACKET_V3 / CAP_NET_RAW readiness
	priv, pErr := sys.Privileges()
	hasNetRaw := pErr == nil && priv.HasNetRaw()
	hasNetAdmin := pErr == nil && priv.HasNetAdmin()
	afInfo, afErr := sys.CheckAFPacket()
	ev.CapNetRaw = hasNetRaw
	ev.AFPacketReady = hasNetRaw && afErr == nil

	switch {
	case pErr != nil:
		rep.addCheck(CheckResult{
			Name:        checkNameEvadeAFPacket,
			Status:      StatusFail,
			Summary:     fmt.Sprintf("Unable to verify CAP_NET_RAW privileges: %v", pErr),
			Remediation: "Ensure /proc/self/status is readable and grant CAP_NET_RAW.",
		})
	case !hasNetRaw:
		rep.addCheck(CheckResult{
			Name:        checkNameEvadeAFPacket,
			Status:      StatusFail,
			Summary:     "CAP_NET_RAW missing; pure-Go AF_PACKET TPACKET_V3 raw transport unavailable",
			Details:     fmt.Sprintf("euid=%d CAP_NET_RAW=false", priv.EffectiveUID),
			Remediation: "Run as root or grant capabilities via 'setcap cap_net_raw,cap_net_admin=eip /usr/local/bin/paqet-ir'.",
		})
	case afErr != nil:
		rep.addCheck(CheckResult{
			Name:        checkNameEvadeAFPacket,
			Status:      StatusFail,
			Summary:     fmt.Sprintf("AF_PACKET TPACKET_V3 probe failed: %v", afErr),
			Details:     "CAP_NET_RAW=true",
			Remediation: "Verify Linux kernel >= 3.2 with CONFIG_PACKET=y (pure-Go AF_PACKET requires zero libpcap).",
		})
	default:
		rep.addCheck(CheckResult{
			Name:    checkNameEvadeAFPacket,
			Status:  StatusPass,
			Summary: "Pure-Go AF_PACKET TPACKET_V3 ready (CAP_NET_RAW present, zero libpcap)",
			Details: fmt.Sprintf("CAP_NET_RAW=true; %s", afInfo),
		})
	}

	// 2. Hardware Crypto Acceleration (record.HasHardwareAES() -> AES-128-GCM vs ChaCha20-Poly1305)
	hwAES := record.HasHardwareAES()
	if opts.HardwareAES != nil {
		hwAES = *opts.HardwareAES
	}
	ev.HardwareAES = hwAES
	var cryptoSummary string
	if hwAES {
		ev.PreferredCipher = "AES-128-GCM (HW AES)"
		cryptoSummary = "Hardware AES acceleration available -> AES-128-GCM (HW AES)"
	} else {
		ev.PreferredCipher = "ChaCha20-Poly1305"
		cryptoSummary = "No hardware AES acceleration -> ChaCha20-Poly1305"
	}
	cryptoDetail := fmt.Sprintf("has_hardware_aes=%t auto_cipher=%s", hwAES, ev.PreferredCipher)
	if cfg != nil {
		cryptoDetail += fmt.Sprintf(" configured_cipher=%s", cfg.Stealth.EffectiveCipher())
	}
	rep.addCheck(CheckResult{
		Name:    checkNameEvadeCrypto,
		Status:  StatusPass,
		Summary: cryptoSummary,
		Details: cryptoDetail,
	})

	// 3. Kernel RST Guard Readiness (eBPF TCX kernel >= 6.6 + CAP_BPF + CAP_PERFMON vs nftables fallback)
	kernelRel, kErr := sys.KernelRelease()
	kernelRel = strings.TrimSpace(kernelRel)
	ev.KernelRelease = kernelRel
	major, minor, parsedKernel := parseKernelMajorMinor(kernelRel)
	ebpfKernelOK := kErr == nil && parsedKernel && (major > 6 || (major == 6 && minor >= 6))
	hasEBPFCaps := pErr == nil && hasNetAdmin && ((priv.HasBPF() && priv.HasPerfmon()) || priv.HasSysAdmin())
	ebpfTCXReady := ebpfKernelOK && hasEBPFCaps
	ev.EBPFTCXReady = ebpfTCXReady
	if ebpfTCXReady {
		ev.RSTGuardBackend = "ebpf_tcx"
	} else {
		ev.RSTGuardBackend = "nftables"
	}

	requestedBackend := irconfig.FirewallBackendAuto
	if cfg != nil {
		requestedBackend = cfg.Firewall.EffectiveBackend()
	}

	switch {
	case !hasNetAdmin:
		rep.addCheck(CheckResult{
			Name:        checkNameEvadeRSTGuard,
			Status:      StatusFail,
			Summary:     "CAP_NET_ADMIN missing; cannot attach eBPF TCX guard or manage nftables RST suppression",
			Details:     fmt.Sprintf("kernel=%s ebpf_tcx_supported=%t requested_backend=%s", nonEmptyStr(kernelRel, "unknown"), ebpfKernelOK, requestedBackend),
			Remediation: "Grant CAP_NET_ADMIN (or run as root / systemd AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_BPF CAP_PERFMON).",
		})
	case ebpfTCXReady:
		rep.addCheck(CheckResult{
			Name:    checkNameEvadeRSTGuard,
			Status:  StatusPass,
			Summary: fmt.Sprintf("eBPF TCX egress guard ready (kernel %s >= 6.6); nftables fallback available", kernelRel),
			Details: fmt.Sprintf("kernel=%s ebpf_tcx_ready=true cap_bpf=%t cap_perfmon=%t fallback=nftables configured_backend=%s", kernelRel, priv.HasBPF(), priv.HasPerfmon(), requestedBackend),
		})
	case ebpfKernelOK && !hasEBPFCaps:
		if requestedBackend == irconfig.FirewallBackendEBPF {
			rep.addCheck(CheckResult{
				Name:        checkNameEvadeRSTGuard,
				Status:      StatusFail,
				Summary:     fmt.Sprintf("firewall.backend=ebpf requires CAP_BPF + CAP_PERFMON on Linux %s", kernelRel),
				Details:     fmt.Sprintf("kernel=%s ebpf_tcx_ready=false cap_bpf=%t cap_perfmon=%t fallback=nftables", kernelRel, priv.HasBPF(), priv.HasPerfmon()),
				Remediation: "Add CAP_BPF CAP_PERFMON to systemd CapabilityBoundingSet/AmbientCapabilities (zero CAP_SYS_ADMIN required) or set firewall.backend to \"auto\" or \"nftables\".",
			})
		} else {
			rep.addCheck(CheckResult{
				Name:        checkNameEvadeRSTGuard,
				Status:      StatusWarn,
				Summary:     fmt.Sprintf("Kernel %s >= 6.6 supports eBPF TCX, but CAP_BPF/CAP_PERFMON missing; automatic nftables fallback ready", kernelRel),
				Details:     fmt.Sprintf("kernel=%s ebpf_tcx_ready=false cap_bpf=%t cap_perfmon=%t active_fallback=nftables configured_backend=%s", kernelRel, priv.HasBPF(), priv.HasPerfmon(), requestedBackend),
				Remediation: "Grant CAP_BPF CAP_PERFMON in systemd CapabilityBoundingSet and AmbientCapabilities to enable zero-RST eBPF TCX without CAP_SYS_ADMIN.",
			})
		}
	case requestedBackend == irconfig.FirewallBackendEBPF:
		rep.addCheck(CheckResult{
			Name:        checkNameEvadeRSTGuard,
			Status:      StatusFail,
			Summary:     fmt.Sprintf("firewall.backend=ebpf requires Linux kernel >= 6.6 (detected %s)", nonEmptyStr(kernelRel, "unknown")),
			Details:     fmt.Sprintf("kernel=%s ebpf_tcx_ready=false fallback=nftables", nonEmptyStr(kernelRel, "unknown")),
			Remediation: "Upgrade kernel to >= 6.6 for eBPF TCX or set firewall.backend to \"auto\" or \"nftables\".",
		})
	default:
		rep.addCheck(CheckResult{
			Name:        checkNameEvadeRSTGuard,
			Status:      StatusWarn,
			Summary:     fmt.Sprintf("Kernel %s < 6.6: eBPF TCX unavailable; automatic nftables fallback ready", nonEmptyStr(kernelRel, "unknown")),
			Details:     fmt.Sprintf("kernel=%s ebpf_tcx_ready=false active_fallback=nftables configured_backend=%s", nonEmptyStr(kernelRel, "unknown"), requestedBackend),
			Remediation: "Upgrade to Linux kernel >= 6.6 to unlock zero-overhead eBPF TCX egress RST suppression.",
		})
	}

	// 4. Available Desync Strategies
	strategies := []string{
		desync.StrategyNone,
		desync.StrategySplitDisorder,
		desync.StrategyTTLPoison,
		irconfig.StealthModeStatelessPSK,
		desync.StrategyCustomFlags,
		desync.StrategyAuto,
	}
	ev.DesyncStrategies = strategies
	desyncSummary := "Available strategies: none, split_disorder, ttl_poison, stateless_psk, custom_flags, auto (Auto-Puncher)"
	desyncDetail := "auto_puncher_cascade=tls13_real(none) -> split_disorder -> ttl_poison -> stateless_psk -> custom_flags"
	if cfg != nil {
		ev.ConfiguredDesync = cfg.Stealth.Desync.EffectiveStrategy()
		desyncDetail = fmt.Sprintf("configured_strategy=%s stealth_mode=%s; %s",
			ev.ConfiguredDesync, cfg.Stealth.Mode, desyncDetail)
	}
	rep.addCheck(CheckResult{
		Name:    checkNameEvadeDesync,
		Status:  StatusPass,
		Summary: desyncSummary,
		Details: desyncDetail,
	})

	// 5. Dual-Stack / IPv6 /64 Multi-Path readiness from config/host
	hasV4 := snap != nil && snap.IPv4 != nil
	hasV6 := snap != nil && snap.IPv6 != nil
	dualStack := hasV4 && hasV6
	ipv6Slash64 := hasV6 && snap.IPv6.SupportsIPv6Rotation()

	var cfgRotationPrefix bool
	if cfg != nil && strings.TrimSpace(cfg.Network.IPv6RotationCIDR) != "" {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(cfg.Network.IPv6RotationCIDR)); err == nil && pfx.Addr().Is6() && pfx.Bits() <= 64 {
			cfgRotationPrefix = true
		}
	}
	if !ipv6Slash64 && hasV6 && cfgRotationPrefix {
		ipv6Slash64 = true
	}

	ev.DualStackReady = dualStack
	ev.IPv6Slash64Ready = ipv6Slash64
	ev.MultiPathReady = dualStack || ipv6Slash64

	var mpDetails []string
	if snap != nil {
		if snap.IPv4 != nil {
			mpDetails = append(mpDetails, fmt.Sprintf("ipv4=%s (%s)", snap.IPv4.LocalIP, snap.IPv4.InterfaceName))
		} else {
			mpDetails = append(mpDetails, "ipv4=unavailable")
		}
		if snap.IPv6 != nil {
			mpDetails = append(mpDetails, fmt.Sprintf("ipv6=%s/%d (%s)", snap.IPv6.LocalIP, snap.IPv6.PrefixLen, snap.IPv6.InterfaceName))
		} else {
			mpDetails = append(mpDetails, "ipv6=unavailable")
		}
	} else if discErr != nil {
		mpDetails = append(mpDetails, fmt.Sprintf("network_discovery_err=%v", discErr))
	}
	if cfg != nil {
		mpDetails = append(mpDetails, fmt.Sprintf("config_mode=%s multipath=%s ipv6_stripes=%d bond_dual_stack=%t",
			cfg.Network.Mode, cfg.Network.Multipath.EffectiveMode(), cfg.Network.Multipath.EffectiveIPv6Stripes(), cfg.Network.Multipath.BondDualStack))
	}

	switch {
	case snap == nil:
		rep.addCheck(CheckResult{
			Name:        checkNameEvadeMultiPath,
			Status:      StatusWarn,
			Summary:     "Unable to probe host dual-stack / IPv6 /64 multi-path readiness",
			Details:     strings.Join(mpDetails, "; "),
			Remediation: "Verify host IPv4/IPv6 default routes and re-run doctor --evade.",
		})
	case dualStack && ipv6Slash64:
		rep.addCheck(CheckResult{
			Name:    checkNameEvadeMultiPath,
			Status:  StatusPass,
			Summary: "Dual-Stack (IPv4+IPv6) and IPv6 /64 striping ready for Active-Active Multi-Path",
			Details: strings.Join(mpDetails, "; "),
		})
	case dualStack:
		rep.addCheck(CheckResult{
			Name:    checkNameEvadeMultiPath,
			Status:  StatusPass,
			Summary: "Dual-Stack (IPv4+IPv6) ready for Active-Active Multi-Path (single-host IPv6, no /64 striping)",
			Details: strings.Join(mpDetails, "; "),
		})
	case ipv6Slash64:
		rep.addCheck(CheckResult{
			Name:    checkNameEvadeMultiPath,
			Status:  StatusPass,
			Summary: "IPv6 /64 prefix ready for Multi-IPv6 Active-Active striping (IPv4 unavailable)",
			Details: strings.Join(mpDetails, "; "),
		})
	default:
		rep.addCheck(CheckResult{
			Name:        checkNameEvadeMultiPath,
			Status:      StatusWarn,
			Summary:     "Single-stack link without IPv6 /64 prefix; Active-Active Multi-Path unavailable",
			Details:     strings.Join(mpDetails, "; "),
			Remediation: "Provision dual-stack (IPv4 + IPv6) or a routed IPv6 /64 subnet to enable Active-Active Multi-Path striping.",
		})
	}

	rep.Evade = ev
}

// parseKernelMajorMinor extracts the leading major.minor version integers from a Linux
// kernel release string such as "6.8.0-149-generic" or "5.15.148".
func parseKernelMajorMinor(rel string) (major, minor int, ok bool) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return 0, 0, false
	}
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	majStr := leadingDigits(parts[0])
	minStr := leadingDigits(parts[1])
	if majStr == "" || minStr == "" {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(majStr)
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, min, true
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func nonEmptyStr(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}
