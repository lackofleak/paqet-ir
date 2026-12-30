//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"paqet/internal/bpf"
	"paqet/internal/bridge"
	"paqet/internal/firewall"
	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/pool"
	"paqet/internal/status"
	"paqet/internal/stealth/canary"
	"paqet/internal/stealth/record"
)

const statusShutdownTimeout = 5 * time.Second

func newRunCmd() *cobra.Command {
	var configPath string

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run a paqet-ir instance (role: iran or kharej)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runInstance(cmd.Context(), configPath)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to paqet-ir YAML configuration file")
	_ = cmd.MarkFlagRequired("config")

	return cmd
}

type canaryTarget struct {
	Interface  string
	FilterOpts bpf.FilterOptions
}

// resolveCanaryTargets computes the distinct NICs and scoped BPF filter options
// for RST-leak canary monitoring, handling both single-NIC and split-NIC dual-stack hosts.
func resolveCanaryTargets(cfg *irconfig.Config, snap netdisc.LinkSnapshot) []canaryTarget {
	baseOpts := bpf.FromConfig(cfg)

	var v4Iface, v6Iface string
	if snap.IPv4 != nil {
		v4Iface = strings.TrimSpace(snap.IPv4.InterfaceName)
	}
	if snap.IPv6 != nil {
		v6Iface = strings.TrimSpace(snap.IPv6.InterfaceName)
	}

	// Split-NIC dual-stack host: attach an independent family-scoped canary monitor
	// to each distinct NIC so neither IPv4 nor IPv6 RST leaks can go unobserved.
	if v4Iface != "" && v6Iface != "" && v4Iface != v6Iface {
		var targets []canaryTarget
		if baseOpts.PeerIPv4 != "" {
			v4Opts := baseOpts
			v4Opts.PeerIPv6 = ""
			v4Opts.IPv6RotationCIDR = ""
			targets = append(targets, canaryTarget{
				Interface:  v4Iface,
				FilterOpts: v4Opts,
			})
		}
		if baseOpts.PeerIPv6 != "" || (baseOpts.Role == bpf.RoleKharej && baseOpts.IPv6RotationCIDR != "") {
			v6Opts := baseOpts
			v6Opts.PeerIPv4 = ""
			targets = append(targets, canaryTarget{
				Interface:  v6Iface,
				FilterOpts: v6Opts,
			})
		}
		if len(targets) > 0 {
			return targets
		}
	}

	iface := strings.TrimSpace(snap.InterfaceName)
	if iface == "" {
		if v4Iface != "" {
			iface = v4Iface
		} else {
			iface = v6Iface
		}
	}
	if iface == "" {
		return nil
	}
	return []canaryTarget{{
		Interface:  iface,
		FilterOpts: baseOpts,
	}}
}

// resolveGuardTargets computes the distinct NICs and address families for the
// eBPF TCX egress Zero-RST Guard, matching split-NIC dual-stack hosts safely.
func resolveGuardTargets(cfg *irconfig.Config, snap netdisc.LinkSnapshot) []firewall.GuardTarget {
	needV4 := cfg.Network.Mode != irconfig.ModeIPv6 && strings.TrimSpace(cfg.Network.PeerIPv4) != ""
	needV6 := cfg.Network.Mode != irconfig.ModeIPv4 &&
		(strings.TrimSpace(cfg.Network.PeerIPv6) != "" || strings.TrimSpace(cfg.Network.IPv6RotationCIDR) != "")

	var v4Iface, v6Iface string
	if snap.IPv4 != nil {
		v4Iface = strings.TrimSpace(snap.IPv4.InterfaceName)
	}
	if snap.IPv6 != nil {
		v6Iface = strings.TrimSpace(snap.IPv6.InterfaceName)
	}

	if v4Iface != "" && v6Iface != "" && v4Iface != v6Iface {
		var targets []firewall.GuardTarget
		if needV4 {
			targets = append(targets, firewall.GuardTarget{
				Interface:  v4Iface,
				EnableIPv4: true,
			})
		}
		if needV6 {
			targets = append(targets, firewall.GuardTarget{
				Interface:  v6Iface,
				EnableIPv6: true,
			})
		}
		if len(targets) > 0 {
			return targets
		}
	}

	iface := strings.TrimSpace(snap.InterfaceName)
	if iface == "" {
		if v4Iface != "" {
			iface = v4Iface
		} else {
			iface = v6Iface
		}
	}
	if iface == "" || (!needV4 && !needV6) {
		return nil
	}
	return []firewall.GuardTarget{{
		Interface:  iface,
		EnableIPv4: needV4,
		EnableIPv6: needV6,
	}}
}

// canaryTracker aggregates one or more outbound RST-leak canary monitors and
// enforces fail-closed degraded status reporting and shutdown signaling.
type canaryTracker struct {
	mu             sync.RWMutex
	monitors       []*canary.Monitor
	recordedLeaks  uint64
	degraded       bool
	degradedReason string

	tripped atomic.Bool
	onTrip  func(canary.LeakEvent)
}

func newCanaryTracker(onTrip func(canary.LeakEvent)) *canaryTracker {
	return &canaryTracker{onTrip: onTrip}
}

func (ct *canaryTracker) AddMonitor(mon *canary.Monitor) {
	if mon == nil {
		return
	}
	ct.mu.Lock()
	ct.monitors = append(ct.monitors, mon)
	ct.mu.Unlock()
}

// HandleLeak records a kernel-leaked TCP RST event, transitions the instance
// into an unhealthy degraded state (so /healthz immediately returns 503), and
// triggers fail-closed shutdown via onTrip.
func (ct *canaryTracker) HandleLeak(ev canary.LeakEvent) {
	ct.mu.Lock()
	ct.recordedLeaks++
	ct.degraded = true
	if ct.degradedReason == "" {
		if strings.TrimSpace(ev.Diagnostic) != "" {
			ct.degradedReason = ev.Diagnostic
		} else {
			ct.degradedReason = "kernel-leaked outbound TCP RST detected"
		}
	}
	onTrip := ct.onTrip
	ct.mu.Unlock()

	ct.tripped.Store(true)
	if onTrip != nil {
		onTrip(ev)
	}
}

func (ct *canaryTracker) Tripped() bool {
	return ct.tripped.Load()
}

func (ct *canaryTracker) Status() (rstCanaryOK bool, rstLeaks uint64, degraded bool, reason string) {
	ct.mu.RLock()
	leaks := ct.recordedLeaks
	var monLeaks uint64
	for _, mon := range ct.monitors {
		monLeaks += mon.LeakedCount()
	}
	if monLeaks > leaks {
		leaks = monLeaks
	}
	degraded = ct.degraded
	reason = ct.degradedReason
	ct.mu.RUnlock()

	tripped := ct.tripped.Load()
	if leaks > 0 && !degraded {
		degraded = true
		if reason == "" {
			reason = "kernel-leaked outbound TCP RST detected"
		}
	}
	return leaks == 0 && !tripped, leaks, degraded, reason
}

func (ct *canaryTracker) CloseAll() error {
	ct.mu.Lock()
	mons := append([]*canary.Monitor(nil), ct.monitors...)
	ct.monitors = nil
	ct.mu.Unlock()

	var firstErr error
	for _, mon := range mons {
		if err := mon.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func convertLinkSnapshot(snap netdisc.LinkSnapshot, ok bool) *status.LinkSnapshotView {
	if !ok {
		return nil
	}
	view := &status.LinkSnapshotView{
		InterfaceName: snap.InterfaceName,
	}
	if len(snap.LocalMAC) > 0 {
		view.LocalMAC = snap.LocalMAC.String()
	}
	if snap.IPv4 != nil {
		v4 := &status.FamilyLinkView{
			InterfaceName: snap.IPv4.InterfaceName,
		}
		if snap.IPv4.LocalIP.IsValid() {
			v4.LocalIP = snap.IPv4.LocalIP.String()
		}
		if snap.IPv4.GatewayIP.IsValid() {
			v4.GatewayIP = snap.IPv4.GatewayIP.String()
		}
		if len(snap.IPv4.GatewayMAC) > 0 {
			v4.GatewayMAC = snap.IPv4.GatewayMAC.String()
		}
		view.IPv4 = v4
	}
	if snap.IPv6 != nil {
		v6 := &status.FamilyLinkView{
			InterfaceName: snap.IPv6.InterfaceName,
		}
		if snap.IPv6.LocalIP.IsValid() {
			v6.LocalIP = snap.IPv6.LocalIP.String()
		}
		if snap.IPv6.GatewayIP.IsValid() {
			v6.GatewayIP = snap.IPv6.GatewayIP.String()
		}
		if len(snap.IPv6.GatewayMAC) > 0 {
			v6.GatewayMAC = snap.IPv6.GatewayMAC.String()
		}
		view.IPv6 = v6
	}
	return view
}

func convertPathStats(in []pool.PathStats) []status.PathStatus {
	if len(in) == 0 {
		return nil
	}
	out := make([]status.PathStatus, 0, len(in))
	for _, p := range in {
		out = append(out, status.PathStatus{
			SessionID: p.SessionID,
			PathID:    p.PathID,
			Family:    p.Family,
			SRTTMs:    p.SRTTMs,
			LossRate:  p.LossRate,
			BtlBwMbps: p.BtlBwMbps,
			TxPackets: p.TxPackets,
			Degraded:  p.Degraded,
		})
	}
	return out
}

func convertSessions(in []pool.SessionStats) []status.SessionStatus {
	out := make([]status.SessionStatus, 0, len(in))
	for _, s := range in {
		out = append(out, status.SessionStatus{
			ID:             s.ID,
			Engine:         s.Engine,
			Family:         s.Family,
			StealthMode:    s.StealthMode,
			LocalAddr:      s.LocalAddr,
			RemoteAddr:     s.RemoteAddr,
			AgeSec:         s.AgeSec,
			Draining:       s.Draining,
			ActiveStreams:  s.ActiveStreams,
			BytesTx:        s.BytesTx,
			BytesRx:        s.BytesRx,
			RTTMs:          s.RTTMs,
			BtlBwMbps:      s.BtlBwMbps,
			SRTTMs:         s.SRTTMs,
			LossRate:       s.LossRate,
			FECRatio:       s.FECRatio,
			RetransmitRate: s.RetransmitRate,
			ActivePaths:    s.ActivePaths,
			PathStats:      convertPathStats(s.PathStats),
		})
	}
	return out
}

func resolveKharejFamilyState(cfg *irconfig.Config, snap netdisc.LinkSnapshot, hasSnap bool) (activeFamily, failoverState string) {
	switch cfg.Network.Mode {
	case irconfig.ModeIPv4:
		return pool.FamilyIPv4, pool.FailoverStateSingleStack
	case irconfig.ModeIPv6:
		return pool.FamilyIPv6, pool.FailoverStateSingleStack
	default: // dual
		if hasSnap {
			if cfg.Network.PreferIPv6Enabled() && snap.IPv6 != nil {
				return pool.FamilyIPv6, pool.FailoverStatePreferredActive
			}
			if snap.IPv4 != nil {
				return pool.FamilyIPv4, pool.FailoverStatePreferredActive
			}
			if snap.IPv6 != nil {
				return pool.FamilyIPv6, pool.FailoverStatePreferredActive
			}
		}
		if cfg.Network.PreferIPv6Enabled() {
			return pool.FamilyIPv6, pool.FailoverStatePreferredActive
		}
		return pool.FamilyIPv4, pool.FailoverStatePreferredActive
	}
}

func buildSnapshotProvider(
	cfg *irconfig.Config,
	latestSnap func() (netdisc.LinkSnapshot, bool),
	getPoolStats func() *pool.PoolStats,
	getServerStats func() *pool.ServerStats,
	tracker *canaryTracker,
) status.SnapshotProvider {
	return buildSnapshotProviderWithFirewall(cfg, latestSnap, getPoolStats, getServerStats, tracker, nil)
}

func buildSnapshotProviderWithFirewall(
	cfg *irconfig.Config,
	latestSnap func() (netdisc.LinkSnapshot, bool),
	getPoolStats func() *pool.PoolStats,
	getServerStats func() *pool.ServerStats,
	tracker *canaryTracker,
	getFirewallBackend func() string,
) status.SnapshotProvider {
	return status.SnapshotFunc(func() status.Snapshot {
		var (
			linkSnap netdisc.LinkSnapshot
			hasSnap  bool
		)
		if latestSnap != nil {
			linkSnap, hasSnap = latestSnap()
		}

		rstOK := true
		var rstLeaks uint64
		var degraded bool
		var degradedReason string
		if tracker != nil {
			rstOK, rstLeaks, degraded, degradedReason = tracker.Status()
		}

		defaultStealth := irconfig.StealthModeTLS13Real
		if cfg.Stealth.Mode == irconfig.StealthModeStatelessPSK {
			defaultStealth = irconfig.StealthModeStatelessPSK
		}
		defaultDesync := cfg.Stealth.Desync.EffectiveStrategy()
		if defaultDesync == irconfig.DesyncStrategyAuto || defaultDesync == "" {
			defaultDesync = irconfig.DesyncStrategyNone
		}
		fwBackend := firewall.ActiveBackendDisabled
		if getFirewallBackend != nil {
			if b := strings.TrimSpace(getFirewallBackend()); b != "" {
				fwBackend = b
			}
		}

		cipherName := cfg.Stealth.EffectiveCipher()
		if cipherName == irconfig.CipherAuto {
			if record.HasHardwareAES() {
				cipherName = irconfig.CipherAES128GCM
			} else {
				cipherName = irconfig.CipherChaCha20Poly1305
			}
		}

		resolveMTU := func(activeFamily string) int {
			switch activeFamily {
			case "ipv6":
				return cfg.Network.MTUIPv6
			case "ipv4":
				return cfg.Network.MTUIPv4
			default:
				if cfg.Network.Mode == irconfig.ModeIPv6 || (cfg.Network.Mode == irconfig.ModeDual && cfg.Network.PreferIPv6Enabled()) {
					return cfg.Network.MTUIPv6
				}
				return cfg.Network.MTUIPv4
			}
		}

		out := status.Snapshot{
			Instance:             cfg.Instance,
			Role:                 cfg.Role,
			Engine:               cfg.Transport.EffectiveEngine(),
			Profile:              cfg.Transport.Profile,
			ActiveStealthMode:    defaultStealth,
			ActiveDesyncStrategy: defaultDesync,
			FirewallBackend:      fwBackend,
			Cipher:               cipherName,
			MTU:                  resolveMTU(""),
			LinkSnapshot:         convertLinkSnapshot(linkSnap, hasSnap),
			RSTCanaryOK:          rstOK,
			RSTLeaks:             rstLeaks,
			Degraded:             degraded,
			DegradedReason:       degradedReason,
			Sessions:             []status.SessionStatus{},
		}

		if getPoolStats != nil {
			if ps := getPoolStats(); ps != nil {
				if ps.Engine != "" {
					out.Engine = ps.Engine
				}
				out.ActiveFamily = ps.ActiveFamily
				if ps.ActiveMTU > 0 {
					out.MTU = ps.ActiveMTU
				} else {
					out.MTU = resolveMTU(out.ActiveFamily)
				}
				if ps.ActiveStealthMode != "" {
					out.ActiveStealthMode = ps.ActiveStealthMode
				}
				if ps.ActiveDesyncStrategy != "" {
					out.ActiveDesyncStrategy = ps.ActiveDesyncStrategy
				}
				out.FailoverState = ps.FailoverState
				out.IdleSleeping = ps.IdleSleeping
				out.TotalRotations = ps.TotalRotations
				out.ActiveStreams = ps.ActiveStreams
				out.TxWireBytes = ps.TxWireBytes
				out.TxPayloadBytes = ps.TxPayloadBytes
				out.WireOverheadRatio = ps.WireOverheadRatio
				out.PacedPackets = ps.PacedPackets
				out.UDPBypassPackets = ps.UDPBypassPackets
				out.BtlBwMbps = ps.BtlBwMbps
				out.SRTTMs = ps.SRTTMs
				out.LossRate = ps.LossRate
				out.FECRatio = ps.FECRatio
				out.RetransmitRate = ps.RetransmitRate
				out.ActivePaths = ps.ActivePaths
				out.PathStats = convertPathStats(ps.PathStats)
				out.Sessions = convertSessions(ps.Sessions)
				return out
			}
		}

		if getServerStats != nil {
			if ss := getServerStats(); ss != nil {
				if ss.Engine != "" {
					out.Engine = ss.Engine
				}
				out.ActiveFamily, out.FailoverState = resolveKharejFamilyState(cfg, linkSnap, hasSnap)
				if ss.ActiveMTU > 0 {
					out.MTU = ss.ActiveMTU
				} else {
					out.MTU = resolveMTU(out.ActiveFamily)
				}
				if ss.ActiveStealthMode != "" {
					out.ActiveStealthMode = ss.ActiveStealthMode
				}
				out.ActiveStreams = ss.ActiveStreams
				out.TxWireBytes = ss.TxWireBytes
				out.TxPayloadBytes = ss.TxPayloadBytes
				out.WireOverheadRatio = ss.WireOverheadRatio
				out.PacedPackets = ss.PacedPackets
				out.UDPBypassPackets = ss.UDPBypassPackets
				out.BtlBwMbps = ss.BtlBwMbps
				out.SRTTMs = ss.SRTTMs
				out.LossRate = ss.LossRate
				out.FECRatio = ss.FECRatio
				out.RetransmitRate = ss.RetransmitRate
				out.ActivePaths = ss.ActivePaths
				out.PathStats = convertPathStats(ss.PathStats)
				out.Sessions = convertSessions(ss.Sessions)
				return out
			}
		}

		out.ActiveFamily, out.FailoverState = resolveKharejFamilyState(cfg, linkSnap, hasSnap)
		return out
	})
}

func lookupIfaceMTU(ifaceName string) int {
	if strings.TrimSpace(ifaceName) == "" {
		return 0
	}
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil || ifi == nil || ifi.MTU <= 0 {
		return 0
	}
	return ifi.MTU
}

func runInstance(parentCtx context.Context, configPath string) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	// 1. Load and validate configuration, logging any operational warnings.
	cfg, err := irconfig.Load(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	for _, w := range cfg.Warnings() {
		logger.Warn("config warning", "instance", cfg.Instance, "warning", w)
	}

	logger.Info("starting paqet-ir",
		"instance", cfg.Instance,
		"role", cfg.Role,
		"mode", cfg.Network.Mode,
		"stealth_mode", cfg.Stealth.Mode,
		"profile", cfg.Transport.Profile,
		"tunnel_port", cfg.Network.TunnelPort,
	)

	// Set up OS signal handling (SIGINT/SIGTERM) plus internal fail-closed cancellation.
	sigCtx, sigStop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer sigStop()

	runCtx, runCancel := context.WithCancel(sigCtx)
	defer runCancel()

	// 2. Start netdisc.Watcher for L2/L3 auto-discovery and gateway MAC tracking.
	watcher := netdisc.NewWatcher(netdisc.NewDiscoverer(), netdisc.Options{
		Interface: cfg.Network.Interface,
		Mode:      cfg.Network.Mode,
		LocalIPv4: cfg.Network.LocalIPv4,
		LocalIPv6: cfg.Network.LocalIPv6,
		PeerIPv4:  cfg.Network.PeerIPv4,
		PeerIPv6:  cfg.Network.PeerIPv6,
	}, netdisc.DefaultWatchInterval)

	snapUpdates, err := watcher.Start(runCtx)
	if err != nil {
		return fmt.Errorf("network discovery failed: %w", err)
	}
	initialSnap, _ := watcher.Latest()
	ifaceMTU := lookupIfaceMTU(initialSnap.InterfaceName)

	logger.Info("network discovery complete",
		"instance", cfg.Instance,
		"interface", initialSnap.InterfaceName,
		"iface_mtu", ifaceMTU,
		"has_ipv4", initialSnap.IPv4 != nil,
		"has_ipv6", initialSnap.IPv6 != nil,
	)

	// Track runtime components for strictly ordered graceful shutdown.
	var (
		brPtr         atomic.Pointer[bridge.Bridge]
		poolMgrPtr    atomic.Pointer[pool.PoolManager]
		dialerPtr     atomic.Pointer[pool.PcapSessionDialer]
		srvRunnerPtr  atomic.Pointer[pool.ServerRunner]
		statusSrv     *status.Server
		fwGuard       *firewall.ActiveGuard
		fwBackendVal  atomic.Value
		shutdownOnce  sync.Once
	)
	fwBackendVal.Store(firewall.ActiveBackendDisabled)

	tracker := newCanaryTracker(func(ev canary.LeakEvent) {
		logger.Error("RST-leak canary tripped; initiating fail-closed shutdown",
			"instance", cfg.Instance,
			"src", ev.Src.String(),
			"dst", ev.Dst.String(),
			"ipv6", ev.IsIPv6,
			"diagnostic", ev.Diagnostic,
		)
		runCancel()
	})

	cleanup := func() {
		shutdownOnce.Do(func() {
			// 1. Stop local bridge listeners first so no new local connections enter.
			if br := brPtr.Load(); br != nil {
				if err := br.Close(); err != nil {
					logger.Warn("bridge close error", "instance", cfg.Instance, "err", err)
				}
			}
			// 2. Close PoolManager / PcapSessionDialer / ServerRunner (transmits graceful Shadow TCP FINs).
			if pm := poolMgrPtr.Load(); pm != nil {
				if err := pm.Close(); err != nil {
					logger.Warn("pool manager close error", "instance", cfg.Instance, "err", err)
				}
			}
			if d := dialerPtr.Load(); d != nil {
				if err := d.Close(); err != nil {
					logger.Warn("pcap session dialer close error", "instance", cfg.Instance, "err", err)
				}
			}
			if sr := srvRunnerPtr.Load(); sr != nil {
				if err := sr.Close(); err != nil {
					logger.Warn("server runner close error", "instance", cfg.Instance, "err", err)
				}
			}
			// 3. Shut down status HTTP server with bounded timeout.
			if statusSrv != nil {
				shutCtx, shutCancel := context.WithTimeout(context.Background(), statusShutdownTimeout)
				if err := statusSrv.Shutdown(shutCtx); err != nil && !errors.Is(err, context.Canceled) {
					logger.Warn("status server shutdown error", "instance", cfg.Instance, "err", err)
				}
				shutCancel()
			}
			// 4. Close all RST-leak canary monitors.
			if err := tracker.CloseAll(); err != nil {
				logger.Warn("canary monitor close error", "instance", cfg.Instance, "err", err)
			}
			// 5. Detach eBPF TCX egress guard / remove runtime-owned firewall rules last
			// so graceful FIN teardown never leaks a kernel RST.
			if fwGuard != nil {
				fwCtx, fwCancel := context.WithTimeout(context.Background(), statusShutdownTimeout)
				if err := fwGuard.Close(fwCtx); err != nil {
					logger.Warn("firewall guard close error", "instance", cfg.Instance, "err", err)
				}
				fwCancel()
			}
			runCancel()
		})
	}
	defer cleanup()

	// 2b. Activate kernel Zero-RST firewall backend (eBPF TCX egress with automatic nftables fallback).
	guardTargets := resolveGuardTargets(cfg, initialSnap)
	guard, fwErr := firewall.ActivateGuard(runCtx, cfg, guardTargets)
	if fwErr == nil {
		fwGuard = guard
		fwBackendVal.Store(guard.Backend())
		switch {
		case guard.Backend() == firewall.ActiveBackendEBPFTCX:
			logger.Info("eBPF TCX egress zero-RST guard active",
				"instance", cfg.Instance,
				"firewall_backend", guard.Backend(),
				"notrack_applied", guard.NotrackApplied(),
				"interfaces", len(guardTargets),
			)
		case guard.FallbackReason() != "":
			logger.Warn("eBPF TCX egress guard unavailable; fell back to nftables",
				"instance", cfg.Instance,
				"firewall_backend", guard.Backend(),
				"reason", guard.FallbackReason(),
			)
		default:
			logger.Info("firewall guard active",
				"instance", cfg.Instance,
				"firewall_backend", guard.Backend(),
			)
		}
	} else {
		requestedBackend := cfg.Firewall.EffectiveBackend()
		if requestedBackend == irconfig.FirewallBackendEBPF {
			return fmt.Errorf("activate required eBPF TCX egress guard: %w", fwErr)
		}
		// Check whether per-instance nftables/iptables rules were already applied externally
		// (e.g., via `paqet-ir fw apply` or systemd ExecStartPre).
		if applied, detail, verifyErr := firewall.VerifyApplied(runCtx, cfg); verifyErr == nil && applied {
			fwBackendVal.Store(firewall.ActiveBackendNFTables)
			logger.Info("using pre-applied host firewall rules",
				"instance", cfg.Instance,
				"firewall_backend", firewall.ActiveBackendNFTables,
				"detail", detail,
			)
		} else if requestedBackend == irconfig.FirewallBackendNFTables {
			return fmt.Errorf("activate nftables firewall: %w", fwErr)
		} else {
			fwBackendVal.Store(firewall.ActiveBackendDisabled)
			logger.Warn("firewall guard disabled (neither eBPF TCX nor nftables available); relying on RST-leak canary",
				"instance", cfg.Instance,
				"firewall_backend", firewall.ActiveBackendDisabled,
				"err", fwErr,
			)
		}
	}

	// 3. Start outbound RST-leak canary monitor(s) on all distinct active NICs.
	if cfg.Stealth.RSTCanaryEnabled() {
		targets := resolveCanaryTargets(cfg, initialSnap)
		if len(targets) == 0 {
			return errors.New("rst canary enabled but no active network interface discovered")
		}
		canaryCfg := canary.ConfigFromIRConfig(cfg)
		for _, target := range targets {
			mon, err := canary.Start(runCtx, target.Interface, target.FilterOpts, canaryCfg, tracker.HandleLeak)
			if err != nil {
				return fmt.Errorf("start rst canary on %q: %w", target.Interface, err)
			}
			tracker.AddMonitor(mon)
			logger.Info("rst-leak canary active",
				"instance", cfg.Instance,
				"interface", target.Interface,
			)
		}
	}

	// 4. Start loopback-only JSON status HTTP server when enabled.
	if cfg.Status.Enabled {
		provider := buildSnapshotProviderWithFirewall(
			cfg,
			watcher.Latest,
			func() *pool.PoolStats {
				if pm := poolMgrPtr.Load(); pm != nil {
					st := pm.Stats()
					return &st
				}
				return nil
			},
			func() *pool.ServerStats {
				if sr := srvRunnerPtr.Load(); sr != nil {
					st := sr.Stats()
					return &st
				}
				return nil
			},
			tracker,
			func() string {
				if v, ok := fwBackendVal.Load().(string); ok {
					return v
				}
				return firewall.ActiveBackendDisabled
			},
		)

		var err error
		statusSrv, err = status.NewServer(cfg.Status.Listen, provider)
		if err != nil {
			return fmt.Errorf("init status server: %w", err)
		}
		if err := statusSrv.Start(); err != nil {
			return fmt.Errorf("start status server: %w", err)
		}
		logger.Info("status server listening",
			"instance", cfg.Instance,
			"addr", statusSrv.Addr(),
		)
	}

	// 5. Start role-specific runtime.
	switch cfg.Role {
	case irconfig.RoleIran:
		dialer, err := pool.NewPcapSessionDialer(pool.PcapSessionDialerOptions{
			Config:          cfg,
			InitialSnapshot: initialSnap,
			SnapshotUpdates: snapUpdates,
			IfaceMTU:        ifaceMTU,
		})
		if err != nil {
			return fmt.Errorf("init pcap session dialer: %w", err)
		}
		dialerPtr.Store(dialer)

		poolMgr, err := pool.NewPoolManager(cfg, pool.PoolManagerOptions{
			Dialer: dialer,
		})
		if err != nil {
			return fmt.Errorf("init pool manager: %w", err)
		}
		if err := poolMgr.Start(runCtx); err != nil {
			_ = poolMgr.Close()
			return fmt.Errorf("start pool manager: %w", err)
		}
		poolMgrPtr.Store(poolMgr)

		br, err := bridge.New(cfg.Forwards, poolMgr, bridge.Options{})
		if err != nil {
			return fmt.Errorf("init bridge: %w", err)
		}
		if err := br.Start(runCtx); err != nil {
			return fmt.Errorf("start bridge: %w", err)
		}
		brPtr.Store(br)

		logger.Info("iran runtime active",
			"instance", cfg.Instance,
			"forwards", len(cfg.Forwards),
			"pool_sessions", cfg.Pool.Sessions,
		)

	case irconfig.RoleKharej:
		srvRunner, err := pool.NewPcapServerRunner(cfg, initialSnap, snapUpdates, pool.ServerOptions{
			IfaceMTU: ifaceMTU,
		})
		if err != nil {
			return fmt.Errorf("init pcap server runner: %w", err)
		}
		if err := srvRunner.Start(runCtx); err != nil {
			_ = srvRunner.Close()
			return fmt.Errorf("start server runner: %w", err)
		}
		srvRunnerPtr.Store(srvRunner)

		logger.Info("kharej runtime active",
			"instance", cfg.Instance,
			"allowed_targets", len(cfg.AllowedTargets),
		)

	default:
		return fmt.Errorf("unsupported role %q", cfg.Role)
	}

	// 6. Block until SIGINT/SIGTERM or fail-closed canary cancellation, then shut down cleanly.
	<-runCtx.Done()

	if tracker.Tripped() {
		_, _, _, reason := tracker.Status()
		logger.Error("shutting down due to fail-closed RST-leak canary", "instance", cfg.Instance)
		cleanup()
		return fmt.Errorf("fail-closed shutdown: %s", reason)
	}

	logger.Info("shutdown signal received; stopping cleanly", "instance", cfg.Instance)
	cleanup()
	logger.Info("paqet-ir stopped cleanly", "instance", cfg.Instance)
	return nil
}
