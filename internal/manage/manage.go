package manage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/goccy/go-yaml"

	"paqet/internal/doctor"
	"paqet/internal/firewall"
	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/pairing"
	"paqet/internal/status"
	"paqet/internal/wizard"
)

const (
	// DefaultConfigDir is the standard production config directory for paqet-ir instances.
	DefaultConfigDir = "/etc/paqet-ir"

	FamilyDualV6 = "dual-v6"
	FamilyDualV4 = "dual-v4"
	FamilyIPv6   = "ipv6"
	FamilyIPv4   = "ipv4"
)

var (
	instanceSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

	// ValidPresetProfiles lists the switchable named KCP presets.
	ValidPresetProfiles = []string{
		irconfig.ProfileEco,
		irconfig.ProfileBalanced,
		irconfig.ProfileGaming,
		irconfig.ProfileThroughput,
		irconfig.ProfileRescue,
	}

	// ValidFamilyModes lists the switchable IP family preference modes.
	ValidFamilyModes = []string{
		FamilyDualV6,
		FamilyDualV4,
		FamilyIPv6,
		FamilyIPv4,
	}

	// ValidStealthModes lists the switchable stealth wire modes.
	ValidStealthModes = []string{
		irconfig.StealthModeTLS13Real,
		irconfig.StealthModeStatelessPSK,
		irconfig.StealthModeAuto,
	}
)

// FirewallRemover removes isolated per-instance firewall rules.
type FirewallRemover interface {
	Remove(ctx context.Context, cfg *irconfig.Config) error
}

type defaultFirewallRemover struct{}

func (defaultFirewallRemover) Remove(ctx context.Context, cfg *irconfig.Config) error {
	return firewall.Remove(ctx, cfg)
}

func (defaultFirewallRemover) ListPaqetRules(ctx context.Context) ([]string, error) {
	return firewall.ListPaqetRules(ctx)
}

func (defaultFirewallRemover) RemoveAllPaqetRules(ctx context.Context) ([]string, error) {
	return firewall.RemoveAllPaqetRules(ctx)
}

type defaultFirewallVerifier struct{}

func (defaultFirewallVerifier) VerifyApplied(ctx context.Context, cfg *irconfig.Config) (bool, string, error) {
	return firewall.VerifyApplied(ctx, cfg)
}

// LocalIPDiscoverer resolves local IPv4/IPv6 addresses when exporting pairing tokens
// from Kharej configs that use local_ipv4/local_ipv6: "auto".
type LocalIPDiscoverer interface {
	DiscoverLocalIPs(ctx context.Context, cfg *irconfig.Config) (localV4, localV6 string, err error)
}

type netdiscIPDiscoverer struct{}

func (netdiscIPDiscoverer) DiscoverLocalIPs(ctx context.Context, cfg *irconfig.Config) (string, string, error) {
	disc := netdisc.NewDiscoverer()
	snap, err := disc.Discover(ctx, netdisc.Options{
		Interface: cfg.Network.Interface,
		Mode:      cfg.Network.Mode,
		LocalIPv4: cfg.Network.LocalIPv4,
		LocalIPv6: cfg.Network.LocalIPv6,
		PeerIPv4:  cfg.Network.PeerIPv4,
		PeerIPv6:  cfg.Network.PeerIPv6,
	})
	if err != nil {
		return "", "", err
	}
	var v4, v6 string
	if snap.IPv4 != nil && snap.IPv4.LocalIP.IsValid() {
		v4 = snap.IPv4.LocalIP.String()
	}
	if snap.IPv6 != nil && snap.IPv6.LocalIP.IsValid() {
		v6 = snap.IPv6.LocalIP.String()
	}
	return v4, v6, nil
}

// Options configures a Manager instance with optional test doubles.
type Options struct {
	ConfigDir     string
	Systemd       SystemdRunner
	Firewall      FirewallRemover
	Status        *StatusClient
	Discoverer    LocalIPDiscoverer
	WizardRunner  func(ctx context.Context, configDir string, in io.Reader, out io.Writer) error
	DoctorRunner  func(ctx context.Context, cfg *irconfig.Config, live bool, out io.Writer) error
	HealthTimeout time.Duration
	In            io.Reader
	Out           io.Writer
	ErrOut        io.Writer
}

// Manager implements post-deployment CLI commands and the interactive SSH menu.
type Manager struct {
	ConfigDir     string
	Systemd       SystemdRunner
	Firewall      FirewallRemover
	Status        *StatusClient
	Discoverer    LocalIPDiscoverer
	WizardRunner  func(ctx context.Context, configDir string, in io.Reader, out io.Writer) error
	DoctorRunner  func(ctx context.Context, cfg *irconfig.Config, live bool, out io.Writer) error
	HealthTimeout time.Duration
	In            io.Reader
	Out           io.Writer
	ErrOut        io.Writer
}

// New creates a Manager with production defaults for any unset dependencies.
func New(opts Options) *Manager {
	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		cfgDir = DefaultConfigDir
	}
	sd := opts.Systemd
	if sd == nil {
		sd = ExecSystemdRunner{}
	}
	fw := opts.Firewall
	if fw == nil {
		fw = defaultFirewallRemover{}
	}
	sc := opts.Status
	if sc == nil {
		sc = NewStatusClient()
	}
	disc := opts.Discoverer
	if disc == nil {
		disc = netdiscIPDiscoverer{}
	}
	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.ErrOut
	if errOut == nil {
		errOut = os.Stderr
	}
	wiz := opts.WizardRunner
	if wiz == nil {
		wiz = func(ctx context.Context, configDir string, r io.Reader, w io.Writer) error {
			_, err := wizard.Run(ctx, wizard.Options{
				ConfigDir: configDir,
				In:        r,
				Out:       w,
			})
			return err
		}
	}
	doc := opts.DoctorRunner
	if doc == nil {
		doc = func(ctx context.Context, cfg *irconfig.Config, live bool, w io.Writer) error {
			rep, err := doctor.Run(ctx, cfg, doctor.Options{
				Live:     live,
				Timeout:  10 * time.Second,
				Firewall: defaultFirewallVerifier{},
			})
			if err != nil {
				return err
			}
			fmt.Fprint(w, rep.FormatText())
			if rep.HasFailures() {
				return fmt.Errorf("doctor reported %d failing check(s)", rep.Failed)
			}
			return nil
		}
	}
	ht := opts.HealthTimeout
	if ht <= 0 {
		ht = defaultHealthWaitTimeout
	}

	return &Manager{
		ConfigDir:     cfgDir,
		Systemd:       sd,
		Firewall:      fw,
		Status:        sc,
		Discoverer:    disc,
		WizardRunner:  wiz,
		DoctorRunner:  doc,
		HealthTimeout: ht,
		In:            in,
		Out:           out,
		ErrOut:        errOut,
	}
}

// ValidateInstanceSlug checks that instance matches the strict paqet-ir slug pattern.
func ValidateInstanceSlug(instance string) error {
	if !instanceSlugRe.MatchString(instance) {
		return fmt.Errorf("invalid instance slug %q (must match ^[a-z0-9][a-z0-9_-]{0,31}$)", instance)
	}
	return nil
}

// ConfigPath returns the expected YAML file path for an instance.
func (m *Manager) ConfigPath(instance string) (string, error) {
	if err := ValidateInstanceSlug(instance); err != nil {
		return "", err
	}
	return filepath.Join(m.ConfigDir, instance+".yaml"), nil
}

// LoadInstance loads and validates /etc/paqet-ir/<instance>.yaml.
func (m *Manager) LoadInstance(instance string) (*irconfig.Config, string, error) {
	path, err := m.ConfigPath(instance)
	if err != nil {
		return nil, "", err
	}
	cfg, err := irconfig.Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, path, fmt.Errorf("instance %q not found (%s does not exist)", instance, path)
		}
		return nil, path, err
	}
	return cfg, path, nil
}

// WriteConfigAtomic validates cfg and writes it atomically (temp file + fsync + rename) with 0600 permissions.
func WriteConfigAtomic(path string, cfg *irconfig.Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal yaml: %w", err)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		data = append(data, '\n')
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ensure config directory %q: %w", dir, err)
	}

	tmpFile, err := os.CreateTemp(dir, ".paqet-ir-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp config file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp config file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp config file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("atomic rename %q -> %q: %w", tmpPath, path, err)
	}
	cleanup = false
	return nil
}

// InstanceSummary represents one row in `paqet-ir list`.
type InstanceSummary struct {
	Instance          string           `json:"instance"`
	ConfigPath        string           `json:"config_path"`
	Role              string           `json:"role"`
	Profile           string           `json:"profile"`
	StealthMode       string           `json:"stealth_mode"`
	ActiveStealthMode string           `json:"active_stealth_mode"`
	ModePrefer        string           `json:"mode_prefer"`
	TunnelPort        uint16           `json:"tunnel_port"`
	Bridge            string           `json:"bridge"`
	SystemdState      string           `json:"systemd_state"`
	ActiveFamily      string           `json:"active_family"`
	Sessions          string           `json:"sessions"`
	RSTLeaks          string           `json:"rst_leaks"`
	LoadError         string           `json:"load_error,omitempty"`
	Snapshot          *status.Snapshot `json:"-"`
	Config            *irconfig.Config `json:"-"`
}

// FormatBytes formats a byte count into human-readable IEC units (B, KiB, MiB, GiB, TiB).
func FormatBytes(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case b >= tib:
		return fmt.Sprintf("%.2f TiB", float64(b)/float64(tib))
	case b >= gib:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// FormatAge formats an age in seconds into a concise human-readable duration (e.g. "4h 12m").
func FormatAge(sec float64) string {
	if sec < 0 {
		sec = 0
	}
	total := int64(sec)
	if total < 60 {
		if sec < 10 && sec != float64(total) {
			return fmt.Sprintf("%.1fs", sec)
		}
		return fmt.Sprintf("%ds", total)
	}
	secs := total % 60
	mins := (total / 60) % 60
	hours := (total / 3600) % 24
	days := total / 86400
	switch {
	case days > 0:
		if hours > 0 {
			return fmt.Sprintf("%dd %dh", days, hours)
		}
		return fmt.Sprintf("%dd", days)
	case hours > 0:
		if mins > 0 {
			return fmt.Sprintf("%dh %dm", hours, mins)
		}
		return fmt.Sprintf("%dh", hours)
	default:
		if secs > 0 {
			return fmt.Sprintf("%dm %ds", mins, secs)
		}
		return fmt.Sprintf("%dm", mins)
	}
}

// FormatBridgeSummary builds a concise BRIDGE column label:
//   - Iran: "18001->28001" (or "18001->28001,+N" for additional forwards)
//   - Kharej: "allow:28001" (or "allow:28001,28002" / "allow:28001,+N", or "allow:any" when empty)
func FormatBridgeSummary(cfg *irconfig.Config) string {
	if cfg == nil {
		return "-"
	}
	extractPort := func(addr string) string {
		_, port, err := net.SplitHostPort(strings.TrimSpace(addr))
		if err != nil || port == "" {
			return strings.TrimSpace(addr)
		}
		return port
	}
	if cfg.Role == irconfig.RoleIran {
		if len(cfg.Forwards) == 0 {
			return "-"
		}
		first := fmt.Sprintf("%s->%s", extractPort(cfg.Forwards[0].Listen), extractPort(cfg.Forwards[0].Target))
		if len(cfg.Forwards) == 1 {
			return first
		}
		return fmt.Sprintf("%s,+%d", first, len(cfg.Forwards)-1)
	}
	if cfg.Role == irconfig.RoleKharej {
		if len(cfg.AllowedTargets) == 0 {
			return "allow:any"
		}
		ports := make([]string, 0, len(cfg.AllowedTargets))
		for _, t := range cfg.AllowedTargets {
			ports = append(ports, extractPort(t))
		}
		if len(ports) <= 2 {
			return "allow:" + strings.Join(ports, ",")
		}
		return fmt.Sprintf("allow:%s,+%d", ports[0], len(ports)-1)
	}
	return "-"
}

// FormatModePrefer formats network.mode and prefer_ipv6 into a concise label.
func FormatModePrefer(netCfg irconfig.NetworkConfig) string {
	switch netCfg.Mode {
	case irconfig.ModeDual:
		if netCfg.PreferIPv6Enabled() {
			return FamilyDualV6
		}
		return FamilyDualV4
	case irconfig.ModeIPv6:
		return FamilyIPv6
	case irconfig.ModeIPv4:
		return FamilyIPv4
	default:
		return netCfg.Mode
	}
}

// List scans ConfigDir for *.yaml files and gathers config, systemd, and live status summaries.
func (m *Manager) List(ctx context.Context) ([]InstanceSummary, error) {
	entries, err := os.ReadDir(m.ConfigDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read config dir %q: %w", m.ConfigDir, err)
	}

	var yamlFiles []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".yaml") && !strings.HasPrefix(name, ".") {
			yamlFiles = append(yamlFiles, name)
		}
	}
	sort.Strings(yamlFiles)

	summaries := make([]InstanceSummary, 0, len(yamlFiles))
	for _, name := range yamlFiles {
		fullPath := filepath.Join(m.ConfigDir, name)
		slug := strings.TrimSuffix(name, ".yaml")
		cfg, err := irconfig.Load(fullPath)
		if err != nil {
			summaries = append(summaries, InstanceSummary{
				Instance:          slug,
				ConfigPath:        fullPath,
				Role:              "invalid",
				Profile:           "-",
				StealthMode:       "-",
				ActiveStealthMode: "-",
				ModePrefer:        "-",
				Bridge:            "-",
				SystemdState:      m.Systemd.State(ctx, UnitName(slug)),
				ActiveFamily:      "-",
				Sessions:          "-",
				RSTLeaks:          "-",
				LoadError:         err.Error(),
			})
			continue
		}

		sum := InstanceSummary{
			Instance:          cfg.Instance,
			ConfigPath:        fullPath,
			Role:              cfg.Role,
			Profile:           cfg.Transport.Profile,
			StealthMode:       cfg.Stealth.Mode,
			ActiveStealthMode: "-",
			ModePrefer:        FormatModePrefer(cfg.Network),
			TunnelPort:        cfg.Network.TunnelPort,
			Bridge:            FormatBridgeSummary(cfg),
			SystemdState:      m.Systemd.State(ctx, UnitName(cfg.Instance)),
			ActiveFamily:      "-",
			Sessions:          "-",
			RSTLeaks:          "-",
			Config:            cfg,
		}

		if cfg.Status.Enabled && strings.TrimSpace(cfg.Status.Listen) != "" {
			if snap, err := m.Status.FetchStatus(ctx, cfg.Status.Listen); err == nil && snap != nil {
				sum.Snapshot = snap
				if snap.ActiveFamily != "" {
					sum.ActiveFamily = snap.ActiveFamily
				}
				if snap.ActiveStealthMode != "" {
					sum.ActiveStealthMode = snap.ActiveStealthMode
				}
				if snap.IdleSleeping {
					sum.Sessions = fmt.Sprintf("%d (idle)", len(snap.Sessions))
				} else {
					sum.Sessions = strconv.Itoa(len(snap.Sessions))
				}
				sum.RSTLeaks = strconv.FormatUint(snap.RSTLeaks, 10)
			}
		}

		summaries = append(summaries, sum)
	}
	return summaries, nil
}

// FormatListTable prints a clean aligned table for `paqet-ir list`.
func FormatListTable(w io.Writer, items []InstanceSummary) {
	if len(items) == 0 {
		fmt.Fprintln(w, "No paqet-ir instances found.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INSTANCE\tROLE\tPROFILE\tSTEALTH\tMODE/PREFER\tTUNNEL_PORT\tBRIDGE\tSYSTEMD_STATE\tACTIVE_FAMILY\tSESSIONS\tRST_LEAKS")
	for _, it := range items {
		port := "-"
		if it.TunnelPort > 0 {
			port = strconv.Itoa(int(it.TunnelPort))
		}
		bridgeCol := it.Bridge
		if bridgeCol == "" {
			bridgeCol = "-"
		}
		stealthCol := it.StealthMode
		if stealthCol == "" {
			stealthCol = "-"
		}
		if it.ActiveStealthMode != "" && it.ActiveStealthMode != "-" {
			if it.StealthMode == irconfig.StealthModeAuto {
				stealthCol = fmt.Sprintf("auto(%s)", it.ActiveStealthMode)
			} else {
				stealthCol = it.ActiveStealthMode
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			it.Instance,
			it.Role,
			it.Profile,
			stealthCol,
			it.ModePrefer,
			port,
			bridgeCol,
			it.SystemdState,
			it.ActiveFamily,
			it.Sessions,
			it.RSTLeaks,
		)
	}
	_ = tw.Flush()
}

// DetailedStatus aggregates config metadata, systemd state, and loopback /healthz + /status telemetry.
type DetailedStatus struct {
	Instance     string                 `json:"instance"`
	ConfigPath   string                 `json:"config_path"`
	Role         string                 `json:"role"`
	Profile      string                 `json:"profile"`
	StealthMode  string                 `json:"stealth_mode"`
	ModePrefer   string                 `json:"mode_prefer"`
	TunnelPort   uint16                 `json:"tunnel_port"`
	SystemdUnit  string                 `json:"systemd_unit"`
	SystemdState string                 `json:"systemd_state"`
	StatusListen string                 `json:"status_listen,omitempty"`
	Online       bool                   `json:"online"`
	OfflineNote  string                 `json:"offline_note,omitempty"`
	Health       *status.HealthResponse `json:"health,omitempty"`
	Snapshot     *status.Snapshot       `json:"status,omitempty"`
}

// GetStatus fetches detailed live status for a single instance.
func (m *Manager) GetStatus(ctx context.Context, instance string) (*DetailedStatus, error) {
	cfg, path, err := m.LoadInstance(instance)
	if err != nil {
		return nil, err
	}
	unit := UnitName(cfg.Instance)
	ds := &DetailedStatus{
		Instance:     cfg.Instance,
		ConfigPath:   path,
		Role:         cfg.Role,
		Profile:      cfg.Transport.Profile,
		StealthMode:  cfg.Stealth.Mode,
		ModePrefer:   FormatModePrefer(cfg.Network),
		TunnelPort:   cfg.Network.TunnelPort,
		SystemdUnit:  unit,
		SystemdState: m.Systemd.State(ctx, unit),
		StatusListen: cfg.Status.Listen,
	}

	if !cfg.Status.Enabled || strings.TrimSpace(cfg.Status.Listen) == "" {
		ds.OfflineNote = "loopback status endpoint is disabled in configuration"
		return ds, nil
	}

	hr, _, hErr := m.Status.FetchHealth(ctx, cfg.Status.Listen)
	if hErr == nil {
		ds.Health = hr
	}
	snap, sErr := m.Status.FetchStatus(ctx, cfg.Status.Listen)
	if sErr == nil {
		ds.Snapshot = snap
		ds.Online = true
		return ds, nil
	}

	if ds.SystemdState == "inactive" || ds.SystemdState == "failed" {
		ds.OfflineNote = fmt.Sprintf("instance is offline (systemd: %s; start with: systemctl start %s)", ds.SystemdState, unit)
	} else {
		ds.OfflineNote = fmt.Sprintf("status endpoint %s unreachable (%v)", cfg.Status.Listen, sErr)
	}
	return ds, nil
}

// FormatStatusText renders a DetailedStatus report cleanly for terminal viewing.
func FormatStatusText(w io.Writer, ds *DetailedStatus) {
	fmt.Fprintf(w, "Instance:      %s (%s)\n", ds.Instance, ds.Role)
	fmt.Fprintf(w, "Config:        %s\n", ds.ConfigPath)
	fmt.Fprintf(w, "Systemd:       %s (%s)\n", ds.SystemdUnit, ds.SystemdState)
	fmt.Fprintf(w, "Profile:       %s | Stealth: %s | Mode: %s | Tunnel Port: %d\n", ds.Profile, ds.StealthMode, ds.ModePrefer, ds.TunnelPort)

	if !ds.Online || ds.Snapshot == nil {
		fmt.Fprintf(w, "Runtime:       OFFLINE (%s)\n", ds.OfflineNote)
		return
	}

	snap := ds.Snapshot
	healthStr := "OK"
	if ds.Health != nil && !ds.Health.OK {
		healthStr = fmt.Sprintf("UNHEALTHY (%s)", ds.Health.Reason)
	} else if !snap.RSTCanaryOK || snap.Degraded {
		healthStr = fmt.Sprintf("DEGRADED (%s)", snap.DegradedReason)
	}

	activeStealth := snap.ActiveStealthMode
	if activeStealth == "" {
		activeStealth = ds.StealthMode
	}
	fmt.Fprintf(w, "Health:        %s | RST Canary OK: %v | RST Leaks: %d\n", healthStr, snap.RSTCanaryOK, snap.RSTLeaks)
	fmt.Fprintf(w, "Active Stealth: %s | Active Family: %s | Failover: %s | Idle Sleeping: %v\n", activeStealth, snap.ActiveFamily, snap.FailoverState, snap.IdleSleeping)
	fmt.Fprintf(w, "Streams:       %d | Rotations: %d | Sessions: %d\n", snap.ActiveStreams, snap.TotalRotations, len(snap.Sessions))

	if snap.LinkSnapshot != nil {
		ls := snap.LinkSnapshot
		fmt.Fprintf(w, "Interface:     %s (MAC: %s)\n", ls.InterfaceName, ls.LocalMAC)
		if ls.IPv4 != nil {
			fmt.Fprintf(w, "  IPv4:        %s via %s (%s) on %s\n", ls.IPv4.LocalIP, ls.IPv4.GatewayIP, ls.IPv4.GatewayMAC, ls.IPv4.InterfaceName)
		}
		if ls.IPv6 != nil {
			fmt.Fprintf(w, "  IPv6:        %s via %s (%s) on %s\n", ls.IPv6.LocalIP, ls.IPv6.GatewayIP, ls.IPv6.GatewayMAC, ls.IPv6.InterfaceName)
		}
	}

	if len(snap.Sessions) > 0 {
		fmt.Fprintln(w, "\nActive Sessions:")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  ID\tFAMILY\tLOCAL\tREMOTE\tAGE\tSTREAMS\tRTT\tTX\tRX\tDRAIN")
		for _, s := range snap.Sessions {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%d\t%dms\t%s\t%s\t%v\n",
				s.ID, s.Family, s.LocalAddr, s.RemoteAddr, FormatAge(s.AgeSec), s.ActiveStreams, s.RTTMs, FormatBytes(s.BytesTx), FormatBytes(s.BytesRx), s.Draining)
		}
		_ = tw.Flush()
	}
}

// RenderStatus outputs a DetailedStatus in JSON or human-readable form.
func RenderStatus(w io.Writer, ds *DetailedStatus, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(ds)
	}
	FormatStatusText(w, ds)
	return nil
}

// SwitchResult describes the outcome of a profile or IP-family update.
type SwitchResult struct {
	Instance        string
	ConfigPath      string
	OldValue        string
	NewValue        string
	ClearedOverride bool
	Restarted       bool
	HealthVerified  bool
	RSTLeaks        uint64
	Hint            string
}

// SwitchProfile updates transport.profile to a valid preset, writes atomically, restarts
// systemd if active, and verifies /healthz + rst_leaks == 0 when running.
func (m *Manager) SwitchProfile(ctx context.Context, instance, profile string) (*SwitchResult, error) {
	prof := strings.ToLower(strings.TrimSpace(profile))
	if !isValidPresetProfile(prof) {
		return nil, fmt.Errorf("invalid profile %q (must be one of: %s)", profile, strings.Join(ValidPresetProfiles, ", "))
	}

	cfg, path, err := m.LoadInstance(instance)
	if err != nil {
		return nil, err
	}

	oldProf := cfg.Transport.Profile
	clearedOverride := hasKCPOverride(cfg.Transport.KCP)
	cfg.Transport.Profile = prof
	cfg.Transport.KCP = irconfig.KCPOverride{}

	if err := WriteConfigAtomic(path, cfg); err != nil {
		return nil, fmt.Errorf("save updated profile: %w", err)
	}

	res := &SwitchResult{
		Instance:        cfg.Instance,
		ConfigPath:      path,
		OldValue:        oldProf,
		NewValue:        prof,
		ClearedOverride: clearedOverride,
	}

	if err := m.restartAndVerifyIfActive(ctx, cfg, res); err != nil {
		return res, err
	}
	return res, nil
}

// SwitchFamily updates network.mode and network.prefer_ipv6 after verifying required peer IPs exist.
func (m *Manager) SwitchFamily(ctx context.Context, instance, family string) (*SwitchResult, error) {
	fam := strings.ToLower(strings.TrimSpace(family))
	if !isValidFamilyMode(fam) {
		return nil, fmt.Errorf("invalid family %q (must be one of: %s)", family, strings.Join(ValidFamilyModes, ", "))
	}

	cfg, path, err := m.LoadInstance(instance)
	if err != nil {
		return nil, err
	}

	oldFam := FormatModePrefer(cfg.Network)
	hasPeer4 := strings.TrimSpace(cfg.Network.PeerIPv4) != ""
	hasPeer6 := strings.TrimSpace(cfg.Network.PeerIPv6) != ""

	switch fam {
	case FamilyDualV6:
		if !hasPeer4 || !hasPeer6 {
			return nil, fmt.Errorf("cannot switch to %q: both network.peer_ipv4 and network.peer_ipv6 must be configured (peer_ipv4=%q, peer_ipv6=%q)",
				fam, cfg.Network.PeerIPv4, cfg.Network.PeerIPv6)
		}
		cfg.Network.Mode = irconfig.ModeDual
		cfg.Network.PreferIPv6 = irconfig.BoolPtr(true)
	case FamilyDualV4:
		if !hasPeer4 || !hasPeer6 {
			return nil, fmt.Errorf("cannot switch to %q: both network.peer_ipv4 and network.peer_ipv6 must be configured (peer_ipv4=%q, peer_ipv6=%q)",
				fam, cfg.Network.PeerIPv4, cfg.Network.PeerIPv6)
		}
		cfg.Network.Mode = irconfig.ModeDual
		cfg.Network.PreferIPv6 = irconfig.BoolPtr(false)
	case FamilyIPv6:
		if !hasPeer6 {
			return nil, fmt.Errorf("cannot switch to %q: network.peer_ipv6 is empty in %s", fam, path)
		}
		cfg.Network.Mode = irconfig.ModeIPv6
		cfg.Network.PreferIPv6 = irconfig.BoolPtr(true)
	case FamilyIPv4:
		if !hasPeer4 {
			return nil, fmt.Errorf("cannot switch to %q: network.peer_ipv4 is empty in %s", fam, path)
		}
		cfg.Network.Mode = irconfig.ModeIPv4
		cfg.Network.PreferIPv6 = irconfig.BoolPtr(false)
	}

	if err := WriteConfigAtomic(path, cfg); err != nil {
		return nil, fmt.Errorf("save updated network family: %w", err)
	}

	res := &SwitchResult{
		Instance:   cfg.Instance,
		ConfigPath: path,
		OldValue:   oldFam,
		NewValue:   fam,
	}

	if err := m.restartAndVerifyIfActive(ctx, cfg, res); err != nil {
		return res, err
	}
	return res, nil
}

// SwitchStealthMode updates stealth.mode to tls13_real, stateless_psk, or auto,
// validates and writes atomically with 0600 permissions, restarts systemd if active,
// and verifies /healthz + rst_leaks == 0 when running.
func (m *Manager) SwitchStealthMode(ctx context.Context, instance, mode string) (*SwitchResult, error) {
	sm := strings.ToLower(strings.TrimSpace(mode))
	if !isValidStealthMode(sm) {
		return nil, fmt.Errorf("invalid stealth mode %q (must be one of: %s)", mode, strings.Join(ValidStealthModes, ", "))
	}

	cfg, path, err := m.LoadInstance(instance)
	if err != nil {
		return nil, err
	}

	oldMode := cfg.Stealth.Mode
	cfg.Stealth.Mode = sm

	if err := WriteConfigAtomic(path, cfg); err != nil {
		return nil, fmt.Errorf("save updated stealth mode: %w", err)
	}

	res := &SwitchResult{
		Instance:   cfg.Instance,
		ConfigPath: path,
		OldValue:   oldMode,
		NewValue:   sm,
	}

	if err := m.restartAndVerifyIfActive(ctx, cfg, res); err != nil {
		return res, err
	}
	return res, nil
}

func isValidStealthMode(m string) bool {
	for _, v := range ValidStealthModes {
		if v == m {
			return true
		}
	}
	return false
}

func (m *Manager) restartAndVerifyIfActive(ctx context.Context, cfg *irconfig.Config, res *SwitchResult) error {
	unit := UnitName(cfg.Instance)
	if !m.Systemd.IsAvailable() {
		res.Hint = fmt.Sprintf("systemd is not active; restart %s manually to apply changes", unit)
		return nil
	}
	state := m.Systemd.State(ctx, unit)
	if state != "active" && state != "activating" {
		res.Hint = fmt.Sprintf("%s is currently %q (not restarted); start it with: systemctl start %s", unit, state, unit)
		return nil
	}

	if err := m.Systemd.Restart(ctx, unit); err != nil {
		return fmt.Errorf("restart %s: %w", unit, err)
	}
	res.Restarted = true

	if cfg.Status.Enabled && strings.TrimSpace(cfg.Status.Listen) != "" {
		_, snap, err := m.Status.VerifyHealthy(ctx, cfg.Status.Listen, m.HealthTimeout)
		if err != nil {
			return fmt.Errorf("post-restart verification failed for %s: %w", cfg.Instance, err)
		}
		res.HealthVerified = true
		if snap != nil {
			res.RSTLeaks = snap.RSTLeaks
		}
	}
	return nil
}

// ExportToken re-exports the paqet-ir:// pairing token for an existing Kharej instance.
func (m *Manager) ExportToken(ctx context.Context, instance, localV4Override, localV6Override string) (string, error) {
	cfg, _, err := m.LoadInstance(instance)
	if err != nil {
		return "", err
	}
	if cfg.Role != irconfig.RoleKharej {
		return "", fmt.Errorf("pairing token can only be exported from a %q instance (instance %q has role %q)",
			irconfig.RoleKharej, cfg.Instance, cfg.Role)
	}

	v4 := strings.TrimSpace(localV4Override)
	if v4 == "" && cfg.Network.LocalIPv4 != "" && cfg.Network.LocalIPv4 != irconfig.AutoValue {
		v4 = strings.TrimSpace(cfg.Network.LocalIPv4)
	}
	v6 := strings.TrimSpace(localV6Override)
	if v6 == "" && cfg.Network.LocalIPv6 != "" && cfg.Network.LocalIPv6 != irconfig.AutoValue {
		v6 = strings.TrimSpace(cfg.Network.LocalIPv6)
	}

	needV4 := (cfg.Network.Mode == irconfig.ModeIPv4 || cfg.Network.Mode == irconfig.ModeDual) && v4 == ""
	needV6 := (cfg.Network.Mode == irconfig.ModeIPv6 || cfg.Network.Mode == irconfig.ModeDual) && v6 == ""
	if (needV4 || needV6) && m.Discoverer != nil {
		discV4, discV6, dErr := m.Discoverer.DiscoverLocalIPs(ctx, cfg)
		if dErr != nil {
			return "", fmt.Errorf("discover local IPs for pairing token (pass --local-ipv4/--local-ipv6 to override): %w", dErr)
		}
		if v4 == "" {
			v4 = discV4
		}
		if v6 == "" {
			v6 = discV6
		}
	}

	tok, err := pairing.FromKharejConfig(cfg, v4, v6)
	if err != nil {
		return "", err
	}
	return pairing.Encode(tok)
}

// ServiceAction runs start, stop, or restart on paqet-ir@<instance>.service.
func (m *Manager) ServiceAction(ctx context.Context, instance, action string) error {
	if _, _, err := m.LoadInstance(instance); err != nil {
		return err
	}
	if !m.Systemd.IsAvailable() {
		return errors.New("systemd is not active on this host")
	}
	unit := UnitName(instance)
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "start":
		return m.Systemd.Start(ctx, unit)
	case "stop":
		return m.Systemd.Stop(ctx, unit)
	case "restart":
		return m.Systemd.Restart(ctx, unit)
	default:
		return fmt.Errorf("unsupported service action %q (must be start, stop, or restart)", action)
	}
}

// Logs streams journalctl logs for paqet-ir@<instance>.service.
func (m *Manager) Logs(ctx context.Context, instance string, lines int, follow bool, out, errOut io.Writer) error {
	if err := ValidateInstanceSlug(instance); err != nil {
		return err
	}
	return m.Systemd.Logs(ctx, UnitName(instance), lines, follow, out, errOut)
}

// Remove stops/disables systemd service, removes isolated firewall rules, and deletes the YAML config.
func (m *Manager) Remove(ctx context.Context, instance string) (string, error) {
	cfg, path, err := m.LoadInstance(instance)
	if err != nil {
		return "", err
	}

	unit := UnitName(cfg.Instance)
	if m.Systemd.IsAvailable() {
		if err := m.Systemd.DisableAndStop(ctx, unit); err != nil {
			return path, fmt.Errorf("stop/disable %s: %w", unit, err)
		}
	}

	if err := m.Firewall.Remove(ctx, cfg); err != nil {
		return path, fmt.Errorf("remove firewall rules for %s: %w", cfg.Instance, err)
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return path, fmt.Errorf("delete config %s: %w", path, err)
	}
	return path, nil
}

func isValidPresetProfile(p string) bool {
	for _, v := range ValidPresetProfiles {
		if p == v {
			return true
		}
	}
	return false
}

func isValidFamilyMode(f string) bool {
	for _, v := range ValidFamilyModes {
		if f == v {
			return true
		}
	}
	return false
}

func hasKCPOverride(o irconfig.KCPOverride) bool {
	return o.NoDelay != nil || o.Interval != nil || o.Resend != nil || o.NC != nil ||
		o.SndWnd != nil || o.RcvWnd != nil || o.DataShards != nil || o.ParityShards != nil ||
		o.DSCP != nil || o.ACKNoDelay != nil || o.SmuxBuf != nil || o.StreamBuf != nil
}
