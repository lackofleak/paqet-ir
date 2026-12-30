package manage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"paqet/internal/irconfig"
)

const (
	// DefaultSystemdUnitPath is the standard installed systemd template unit path.
	DefaultSystemdUnitPath = "/etc/systemd/system/paqet-ir@.service"
	// DefaultStateDir is the standard runtime state directory for paqet-ir.
	DefaultStateDir = "/var/lib/paqet-ir"
	// DefaultBinaryPath is the standard installed binary path for paqet-ir.
	DefaultBinaryPath = "/usr/local/bin/paqet-ir"
)

var standardBinDirs = map[string]struct{}{
	"/usr/local/bin":  {},
	"/usr/bin":        {},
	"/usr/local/sbin": {},
	"/usr/sbin":       {},
	"/bin":            {},
	"/sbin":           {},
}

var protectedSystemDirs = map[string]struct{}{
	"/":               {},
	"/etc":            {},
	"/var":            {},
	"/var/lib":        {},
	"/usr":            {},
	"/usr/local":      {},
	"/usr/local/bin":  {},
	"/usr/bin":        {},
	"/usr/sbin":       {},
	"/usr/local/sbin": {},
	"/bin":            {},
	"/sbin":           {},
	"/home":           {},
	"/root":           {},
	"/tmp":            {},
}

// FirewallCleaner extends FirewallRemover with orphan-safe global paqet-ir
// firewall artifact discovery and surgical cleanup.
type FirewallCleaner interface {
	FirewallRemover
	ListPaqetRules(ctx context.Context) ([]string, error)
	RemoveAllPaqetRules(ctx context.Context) ([]string, error)
}

// UninstallOptions configures surgical host uninstallation of paqet-ir.
// Path fields and runner dependencies are injectable for deterministic testing.
type UninstallOptions struct {
	DryRun     bool
	Purge      bool
	KeepConfig bool

	ConfigDir  string
	UnitPath   string
	StateDir   string
	BinaryPath string

	Systemd        SystemdRunner
	Firewall       FirewallCleaner
	ExecutablePath func() (string, error)
}

// UninstallPlan describes every discovered paqet-ir artifact and what
// ExecuteUninstall will remove or preserve.
type UninstallPlan struct {
	ConfigDir         string
	ConfigFiles       []string
	Instances         []string
	SystemdAvailable  bool
	SystemdUnits      []string
	OrphanedUnits     []string
	UnitFilePath      string
	UnitWantsLinks    []string
	StateDir          string
	ConfigDirExists   bool
	RemoveConfigDir   bool
	BinaryPaths       []string
	FirewallArtifacts []string
	Warnings          []string

	configs []*irconfig.Config
}

// IsEmpty reports whether no removable paqet-ir artifacts were discovered.
func (p *UninstallPlan) IsEmpty() bool {
	if p == nil {
		return true
	}
	return len(p.SystemdUnits) == 0 &&
		len(p.UnitWantsLinks) == 0 &&
		p.UnitFilePath == "" &&
		p.StateDir == "" &&
		!p.RemoveConfigDir &&
		len(p.BinaryPaths) == 0 &&
		len(p.FirewallArtifacts) == 0
}

// UninstallResult summarizes the actions performed by Uninstall.
type UninstallResult struct {
	Plan             *UninstallPlan
	DryRun           bool
	StoppedUnits     []string
	RemovedFirewall  []string
	RemovedUnitFile  string
	RemovedWants     []string
	DaemonReloaded   bool
	ResetFailedRan   bool
	RemovedStateDir  string
	RemovedConfigDir string
	KeptConfigDir    string
	RemovedBinaries  []string
}

type resolvedUninstallOpts struct {
	dryRun     bool
	purge      bool
	keepConfig bool
	configDir  string
	unitPath   string
	stateDir   string
	binaryPath string
	systemd    SystemdRunner
	firewall   FirewallCleaner
	exePathFn  func() (string, error)
}

func resolveUninstallOptions(opts UninstallOptions) (resolvedUninstallOpts, error) {
	if opts.Purge && opts.KeepConfig {
		return resolvedUninstallOpts{}, errors.New("conflicting options: --purge and --keep-config cannot be used together")
	}

	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		cfgDir = DefaultConfigDir
	}
	unitPath := strings.TrimSpace(opts.UnitPath)
	if unitPath == "" {
		unitPath = DefaultSystemdUnitPath
	}
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		stateDir = DefaultStateDir
	}
	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		binPath = DefaultBinaryPath
	}

	sd := opts.Systemd
	if sd == nil {
		sd = ExecSystemdRunner{}
	}
	fw := opts.Firewall
	if fw == nil {
		fw = defaultFirewallRemover{}
	}
	exeFn := opts.ExecutablePath
	if exeFn == nil {
		exeFn = os.Executable
	}

	return resolvedUninstallOpts{
		dryRun:     opts.DryRun,
		purge:      opts.Purge,
		keepConfig: opts.KeepConfig,
		configDir:  filepath.Clean(cfgDir),
		unitPath:   filepath.Clean(unitPath),
		stateDir:   filepath.Clean(stateDir),
		binaryPath: filepath.Clean(binPath),
		systemd:    sd,
		firewall:   fw,
		exePathFn:  exeFn,
	}, nil
}

// PlanUninstall inspects the host in read-only mode and returns an UninstallPlan
// listing every paqet-ir instance config, systemd unit (including orphans),
// template unit, state dir, config dir, binary path, and firewall artifact.
func PlanUninstall(ctx context.Context, opts UninstallOptions) (*UninstallPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ro, err := resolveUninstallOptions(opts)
	if err != nil {
		return nil, err
	}

	plan := &UninstallPlan{
		ConfigDir:        ro.configDir,
		SystemdAvailable: ro.systemd.IsAvailable(),
	}

	// 1. Discover all <instance>.yaml files in ConfigDir.
	configuredUnits := make(map[string]struct{})
	instanceSet := make(map[string]struct{})

	if info, statErr := os.Lstat(ro.configDir); statErr == nil {
		plan.ConfigDirExists = true
		plan.RemoveConfigDir = ro.purge && !ro.keepConfig
		if info.IsDir() {
			entries, readErr := os.ReadDir(ro.configDir)
			if readErr != nil {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not read config dir %s: %v", ro.configDir, readErr))
			} else {
				for _, e := range entries {
					if e.IsDir() {
						continue
					}
					name := e.Name()
					if !strings.HasSuffix(name, ".yaml") || strings.HasPrefix(name, ".") {
						continue
					}
					fullPath := filepath.Join(ro.configDir, name)
					plan.ConfigFiles = append(plan.ConfigFiles, fullPath)

					slug := strings.TrimSuffix(name, ".yaml")
					if cfg, loadErr := irconfig.Load(fullPath); loadErr == nil && cfg != nil {
						plan.configs = append(plan.configs, cfg)
						if strings.TrimSpace(cfg.Instance) != "" {
							slug = strings.TrimSpace(cfg.Instance)
						}
					}
					if slug != "" {
						instanceSet[slug] = struct{}{}
						unit := UnitName(slug)
						if IsPaqetInstanceUnit(unit) {
							configuredUnits[unit] = struct{}{}
						}
					}
				}
			}
		}
	}
	sort.Strings(plan.ConfigFiles)

	// 2. Discover all paqet-ir@*.service units (live systemd + wants symlinks + configured YAMLs).
	unitSet := make(map[string]struct{})
	orphanSet := make(map[string]struct{})

	if plan.SystemdAvailable {
		listed, listErr := ro.systemd.ListUnits(ctx, SystemdInstanceGlob)
		if listErr != nil {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not list systemd units: %v", listErr))
		}
		for _, u := range listed {
			if !IsPaqetInstanceUnit(u) {
				continue
			}
			unitSet[u] = struct{}{}
			if inst, ok := InstanceFromUnit(u); ok {
				instanceSet[inst] = struct{}{}
			}
			if _, configured := configuredUnits[u]; !configured {
				orphanSet[u] = struct{}{}
			}
		}
		for u := range configuredUnits {
			unitSet[u] = struct{}{}
		}
	}

	// Scan <unitDir>/*.wants/paqet-ir@*.service symlinks to catch orphaned enabled links.
	unitDir := filepath.Dir(ro.unitPath)
	if wantsMatches, globErr := filepath.Glob(filepath.Join(unitDir, "*.wants", SystemdInstanceGlob)); globErr == nil {
		for _, linkPath := range wantsMatches {
			base := filepath.Base(linkPath)
			if !IsPaqetInstanceUnit(base) {
				continue
			}
			plan.UnitWantsLinks = append(plan.UnitWantsLinks, linkPath)
			if inst, ok := InstanceFromUnit(base); ok {
				instanceSet[inst] = struct{}{}
			}
			unitSet[base] = struct{}{}
			if _, configured := configuredUnits[base]; !configured {
				orphanSet[base] = struct{}{}
			}
		}
	}
	sort.Strings(plan.UnitWantsLinks)

	plan.SystemdUnits = sortedMapKeys(unitSet)
	plan.OrphanedUnits = sortedMapKeys(orphanSet)
	plan.Instances = sortedMapKeys(instanceSet)

	// 3. Check systemd template unit file.
	if _, statErr := os.Lstat(ro.unitPath); statErr == nil {
		plan.UnitFilePath = ro.unitPath
	}

	// 4. Check state directory.
	if _, statErr := os.Lstat(ro.stateDir); statErr == nil {
		plan.StateDir = ro.stateDir
	}

	// 5. Discover binary paths: configured/default path plus current executable if inside standard bin paths.
	binSet := make(map[string]struct{})
	addBinIfExists := func(p string) {
		p = filepath.Clean(strings.TrimSpace(p))
		if p == "" || p == "." || p == "/" {
			return
		}
		if info, statErr := os.Lstat(p); statErr == nil && !info.IsDir() {
			binSet[p] = struct{}{}
		}
	}
	addBinIfExists(ro.binaryPath)
	if exe, exeErr := ro.exePathFn(); exeErr == nil && strings.TrimSpace(exe) != "" {
		cleanExe := filepath.Clean(exe)
		if filepath.Base(cleanExe) == "paqet-ir" && isStandardBinDir(filepath.Dir(cleanExe)) {
			addBinIfExists(cleanExe)
		}
	}
	plan.BinaryPaths = sortedMapKeys(binSet)

	// 6. Discover paqet_ir_* / PAQET_IR_* firewall artifacts.
	fwArtifacts, fwErr := ro.firewall.ListPaqetRules(ctx)
	if fwErr != nil {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("could not inspect live firewall rules: %v", fwErr))
	}
	if len(fwArtifacts) > 0 {
		sort.Strings(fwArtifacts)
		plan.FirewallArtifacts = fwArtifacts
	}

	return plan, nil
}

// Uninstall discovers and surgically removes all paqet-ir host artifacts in the
// required order. When opts.DryRun is true, it performs discovery only and makes
// zero filesystem, systemd, or firewall changes.
func Uninstall(ctx context.Context, opts UninstallOptions) (*UninstallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	plan, err := PlanUninstall(ctx, opts)
	if err != nil {
		return nil, err
	}
	if opts.DryRun {
		return &UninstallResult{
			Plan:   plan,
			DryRun: true,
		}, nil
	}
	return ExecuteUninstall(ctx, opts, plan)
}

// ExecuteUninstall runs a previously discovered UninstallPlan in strict surgical
// order:
//  1. Stop & disable all paqet-ir@*.service instances (including orphans).
//  2. Run RemoveAllPaqetRules and per-instance firewall cleanup.
//  3. Remove systemd template unit + daemon-reload + reset-failed.
//  4. Remove state directory.
//  5. Remove config directory ONLY when Purge && !KeepConfig.
//  6. Remove binary files last.
func ExecuteUninstall(ctx context.Context, opts UninstallOptions, plan *UninstallPlan) (*UninstallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ro, err := resolveUninstallOptions(opts)
	if err != nil {
		return nil, err
	}
	if plan == nil {
		plan, err = PlanUninstall(ctx, opts)
		if err != nil {
			return nil, err
		}
	}

	res := &UninstallResult{
		Plan:   plan,
		DryRun: ro.dryRun,
	}
	if ro.dryRun {
		return res, nil
	}

	var errs []error

	// Step 1: Stop & disable all paqet-ir@*.service instances.
	for _, unit := range plan.SystemdUnits {
		if !IsPaqetInstanceUnit(unit) {
			continue
		}
		if ro.systemd.IsAvailable() {
			if err := ro.systemd.DisableAndStop(ctx, unit); err != nil {
				errs = append(errs, fmt.Errorf("stop/disable %s: %w", unit, err))
				continue
			}
			res.StoppedUnits = append(res.StoppedUnits, unit)
		}
	}
	for _, linkPath := range plan.UnitWantsLinks {
		if !IsPaqetInstanceUnit(filepath.Base(linkPath)) {
			continue
		}
		if err := os.Remove(linkPath); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove unit symlink %s: %w", linkPath, err))
			}
			continue
		}
		res.RemovedWants = append(res.RemovedWants, linkPath)
	}

	// Step 2: Orphan-safe global paqet-ir firewall cleanup + per-instance cleanup.
	removedFW, fwAllErr := ro.firewall.RemoveAllPaqetRules(ctx)
	res.RemovedFirewall = append(res.RemovedFirewall, removedFW...)
	if fwAllErr != nil {
		errs = append(errs, fmt.Errorf("remove paqet firewall rules: %w", fwAllErr))
	}
	for _, cfg := range plan.configs {
		if err := ro.firewall.Remove(ctx, cfg); err != nil && !isNoFirewallBackendErr(err) {
			errs = append(errs, fmt.Errorf("remove firewall rules for %s: %w", cfg.Instance, err))
		}
	}

	// Step 3: Remove systemd template unit + daemon-reload + reset-failed.
	if plan.UnitFilePath != "" {
		if err := os.Remove(plan.UnitFilePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove systemd unit %s: %w", plan.UnitFilePath, err))
		} else {
			res.RemovedUnitFile = plan.UnitFilePath
		}
	}
	if ro.systemd.IsAvailable() {
		if err := ro.systemd.DaemonReload(ctx); err != nil {
			errs = append(errs, fmt.Errorf("systemctl daemon-reload: %w", err))
		} else {
			res.DaemonReloaded = true
		}
		if err := ro.systemd.ResetFailed(ctx, SystemdInstanceGlob); err != nil {
			errs = append(errs, fmt.Errorf("systemctl reset-failed %s: %w", SystemdInstanceGlob, err))
		} else {
			res.ResetFailedRan = true
		}
	}

	// Step 4: Remove state directory.
	if plan.StateDir != "" {
		if !isSafeRemovalDir(plan.StateDir) {
			errs = append(errs, fmt.Errorf("refusing to delete unsafe state directory path %q", plan.StateDir))
		} else if err := os.RemoveAll(plan.StateDir); err != nil {
			errs = append(errs, fmt.Errorf("remove state dir %s: %w", plan.StateDir, err))
		} else {
			res.RemovedStateDir = plan.StateDir
		}
	}

	// Step 5: Remove config directory ONLY when Purge && !KeepConfig.
	if ro.purge && !ro.keepConfig && plan.RemoveConfigDir && plan.ConfigDir != "" {
		if !isSafeRemovalDir(plan.ConfigDir) {
			errs = append(errs, fmt.Errorf("refusing to delete unsafe config directory path %q", plan.ConfigDir))
		} else if err := os.RemoveAll(plan.ConfigDir); err != nil {
			errs = append(errs, fmt.Errorf("remove config dir %s: %w", plan.ConfigDir, err))
		} else {
			res.RemovedConfigDir = plan.ConfigDir
		}
	} else if plan.ConfigDirExists {
		res.KeptConfigDir = plan.ConfigDir
	}

	// Step 6: Remove binary last (only when earlier cleanup steps succeeded).
	if len(errs) == 0 {
		for _, binPath := range plan.BinaryPaths {
			if err := os.Remove(binPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove binary %s: %w", binPath, err))
				continue
			}
			res.RemovedBinaries = append(res.RemovedBinaries, binPath)
		}
	}

	return res, errors.Join(errs...)
}

// FormatUninstallPlan renders a clear human-readable summary of everything that
// will be removed (or preserved) before confirmation or during --dry-run.
func FormatUninstallPlan(w io.Writer, plan *UninstallPlan, dryRun bool) {
	if plan == nil {
		return
	}
	if dryRun {
		fmt.Fprintln(w, "paqet-ir Uninstall Plan (DRY RUN — no changes will be made)")
	} else {
		fmt.Fprintln(w, "paqet-ir Uninstall Plan (surgical cleanup — host firewalls & other services untouched)")
	}
	fmt.Fprintln(w, strings.Repeat("-", 72))

	orphanSet := make(map[string]struct{}, len(plan.OrphanedUnits))
	for _, u := range plan.OrphanedUnits {
		orphanSet[u] = struct{}{}
	}

	fmt.Fprintln(w, "1. Systemd instance services to stop & disable:")
	if len(plan.SystemdUnits) == 0 {
		fmt.Fprintln(w, "   (none)")
	} else {
		for _, u := range plan.SystemdUnits {
			if _, isOrphan := orphanSet[u]; isOrphan {
				fmt.Fprintf(w, "   - %s (orphaned)\n", u)
			} else {
				fmt.Fprintf(w, "   - %s\n", u)
			}
		}
	}

	fmt.Fprintln(w, "2. Firewall artifacts to remove (paqet_ir_* / PAQET_IR_* only):")
	if len(plan.FirewallArtifacts) == 0 {
		fmt.Fprintln(w, "   (none detected)")
	} else {
		for _, art := range plan.FirewallArtifacts {
			fmt.Fprintf(w, "   - %s\n", art)
		}
	}

	fmt.Fprintln(w, "3. Systemd template unit & daemon state:")
	if plan.UnitFilePath != "" {
		fmt.Fprintf(w, "   - delete %s\n", plan.UnitFilePath)
	} else {
		fmt.Fprintln(w, "   - template unit: (not present)")
	}
	for _, link := range plan.UnitWantsLinks {
		fmt.Fprintf(w, "   - delete symlink %s\n", link)
	}
	if plan.SystemdAvailable {
		fmt.Fprintf(w, "   - run systemctl daemon-reload & reset-failed %s\n", SystemdInstanceGlob)
	}

	fmt.Fprintln(w, "4. State directory:")
	if plan.StateDir != "" {
		fmt.Fprintf(w, "   - delete %s\n", plan.StateDir)
	} else {
		fmt.Fprintln(w, "   - (not present)")
	}

	fmt.Fprintln(w, "5. Configuration directory:")
	switch {
	case plan.RemoveConfigDir:
		fmt.Fprintf(w, "   - DELETE %s (--purge enabled; %d YAML file(s))\n", plan.ConfigDir, len(plan.ConfigFiles))
		for _, f := range plan.ConfigFiles {
			fmt.Fprintf(w, "     * %s\n", f)
		}
	case plan.ConfigDirExists:
		fmt.Fprintf(w, "   - KEEP %s (%d YAML file(s); pass --purge to delete)\n", plan.ConfigDir, len(plan.ConfigFiles))
	default:
		fmt.Fprintln(w, "   - (not present)")
	}

	fmt.Fprintln(w, "6. Binary files (removed last):")
	if len(plan.BinaryPaths) == 0 {
		fmt.Fprintln(w, "   (not present)")
	} else {
		for _, b := range plan.BinaryPaths {
			fmt.Fprintf(w, "   - delete %s\n", b)
		}
	}

	if len(plan.Warnings) > 0 {
		fmt.Fprintln(w, "Notes:")
		for _, warn := range plan.Warnings {
			fmt.Fprintf(w, "   ! %s\n", warn)
		}
	}
}

// FormatUninstallResult prints a concise summary after Uninstall finishes.
func FormatUninstallResult(w io.Writer, res *UninstallResult) {
	if res == nil {
		return
	}
	fmt.Fprintln(w, "paqet-ir uninstall complete:")
	if len(res.StoppedUnits) > 0 {
		fmt.Fprintf(w, "  Stopped/disabled units: %s\n", strings.Join(res.StoppedUnits, ", "))
	}
	if len(res.RemovedFirewall) > 0 {
		fmt.Fprintf(w, "  Removed firewall rules: %s\n", strings.Join(res.RemovedFirewall, ", "))
	}
	if res.RemovedUnitFile != "" {
		fmt.Fprintf(w, "  Removed systemd unit:   %s\n", res.RemovedUnitFile)
	}
	if res.RemovedStateDir != "" {
		fmt.Fprintf(w, "  Removed state dir:      %s\n", res.RemovedStateDir)
	}
	if res.RemovedConfigDir != "" {
		fmt.Fprintf(w, "  Purged config dir:      %s\n", res.RemovedConfigDir)
	} else if res.KeptConfigDir != "" {
		fmt.Fprintf(w, "  Kept config dir:        %s (use --purge to delete)\n", res.KeptConfigDir)
	}
	if len(res.RemovedBinaries) > 0 {
		fmt.Fprintf(w, "  Removed binary:         %s\n", strings.Join(res.RemovedBinaries, ", "))
	}
}

func isStandardBinDir(dir string) bool {
	_, ok := standardBinDirs[filepath.Clean(dir)]
	return ok
}

func isSafeRemovalDir(dir string) bool {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" || clean == "." {
		return false
	}
	_, protected := protectedSystemDirs[clean]
	return !protected
}

func isNoFirewallBackendErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "neither nft nor required iptables/ip6tables binaries found")
}

func sortedMapKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
