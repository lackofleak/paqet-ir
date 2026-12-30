package manage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"paqet/internal/firewall"
)

type mockFWCmdRunner struct {
	mu    sync.Mutex
	bins  map[string]string
	calls [][]string
	runFn func(name string, args []string) (stdout, stderr string, err error)
}

func (m *mockFWCmdRunner) LookPath(name string) (string, error) {
	if p, ok := m.bins[name]; ok {
		return p, nil
	}
	return "", fmt.Errorf("%s not found", name)
}

func (m *mockFWCmdRunner) Run(_ context.Context, _ string, name string, args ...string) (string, string, error) {
	m.mu.Lock()
	m.calls = append(m.calls, append([]string{name}, args...))
	fn := m.runFn
	m.mu.Unlock()
	if fn != nil {
		return fn(name, args)
	}
	return "", "", nil
}

type orderedSystemd struct {
	*fakeSystemd
	onDisableStop  func(unit string)
	onDaemonReload func()
	onResetFailed  func(pattern string)
}

func (o *orderedSystemd) DisableAndStop(ctx context.Context, unit string) error {
	if o.onDisableStop != nil {
		o.onDisableStop(unit)
	}
	return o.fakeSystemd.DisableAndStop(ctx, unit)
}

func (o *orderedSystemd) DaemonReload(ctx context.Context) error {
	if o.onDaemonReload != nil {
		o.onDaemonReload()
	}
	return o.fakeSystemd.DaemonReload(ctx)
}

func (o *orderedSystemd) ResetFailed(ctx context.Context, pattern string) error {
	if o.onResetFailed != nil {
		o.onResetFailed(pattern)
	}
	return o.fakeSystemd.ResetFailed(ctx, pattern)
}

type uninstallFixture struct {
	root       string
	configDir  string
	unitDir    string
	unitPath   string
	wantsLink  string
	stateDir   string
	binaryPath string
}

func setupUninstallFixture(t *testing.T, withConfigs bool) uninstallFixture {
	t.Helper()
	root := t.TempDir()
	configDir := filepath.Join(root, "etc", "paqet-ir")
	unitDir := filepath.Join(root, "etc", "systemd", "system")
	wantsDir := filepath.Join(unitDir, "multi-user.target.wants")
	unitPath := filepath.Join(unitDir, "paqet-ir@.service")
	wantsLink := filepath.Join(wantsDir, "paqet-ir@orphan02.service")
	stateDir := filepath.Join(root, "var", "lib", "paqet-ir")
	binaryPath := filepath.Join(root, "usr", "local", "bin", "paqet-ir")

	for _, dir := range []string{unitDir, wantsDir, stateDir, filepath.Dir(binaryPath)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	if withConfigs {
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", configDir, err)
		}
		if err := WriteConfigAtomic(filepath.Join(configDir, "eu01.yaml"), makeIranConfig("eu01", "", true)); err != nil {
			t.Fatalf("write eu01.yaml: %v", err)
		}
		if err := WriteConfigAtomic(filepath.Join(configDir, "node02.yaml"), makeKharejConfig("node02", "203.0.113.10", "2001:db8:1::10")); err != nil {
			t.Fatalf("write node02.yaml: %v", err)
		}
	}

	if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=paqet-ir (%i)\n"), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}
	if err := os.Symlink(unitPath, wantsLink); err != nil {
		t.Fatalf("create wants symlink: %v", err)
	}
	// Non-paqet symlink in the same wants directory must NEVER be touched.
	otherLink := filepath.Join(wantsDir, "sshd.service")
	if err := os.WriteFile(otherLink, []byte("keep me\n"), 0o644); err != nil {
		t.Fatalf("write non-paqet wants file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "runtime.state"), []byte("ok\n"), 0o600); err != nil {
		t.Fatalf("write state file: %v", err)
	}
	if err := os.WriteFile(binaryPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	return uninstallFixture{
		root:       root,
		configDir:  configDir,
		unitDir:    unitDir,
		unitPath:   unitPath,
		wantsLink:  wantsLink,
		stateDir:   stateDir,
		binaryPath: binaryPath,
	}
}

func makeIsolatedFirewallMock() *mockFWCmdRunner {
	return &mockFWCmdRunner{
		bins: map[string]string{
			"nft":           "/usr/sbin/nft",
			"iptables":      "/usr/sbin/iptables",
			"iptables-save": "/usr/sbin/iptables-save",
		},
		runFn: func(name string, args []string) (string, string, error) {
			if name == "nft" && slices.Equal(args, []string{"list", "tables"}) {
				return strings.Join([]string{
					"table inet filter",
					"table inet ufw",
					"table inet paqet_ir_eu01",
					"table inet paqet_ir_orphan01",
				}, "\n"), "", nil
			}
			if name == "nft" && len(args) >= 2 && args[0] == "list" && args[1] == "table" {
				return "", "Error: No such file or directory", errors.New("exit status 1")
			}
			if name == "iptables-save" {
				return strings.Join([]string{
					"*filter",
					":INPUT ACCEPT [0:0]",
					":OUTPUT ACCEPT [0:0]",
					":DOCKER-USER - [0:0]",
					":PAQET_IR_ORPHAN02_RST - [0:0]",
					"-A OUTPUT -j DOCKER-USER",
					"-A OUTPUT -j PAQET_IR_ORPHAN02_RST",
					"COMMIT",
				}, "\n"), "", nil
			}
			return "", "", nil
		},
	}
}

func TestUninstall_DryRunMakesZeroChanges(t *testing.T) {
	fx := setupUninstallFixture(t, true)
	sd := newFakeSystemd(true)
	// Include a non-paqet unit to confirm strict filtering.
	sd.units = []string{"paqet-ir@eu01.service", "paqet-ir@orphan01.service", "sshd.service", "paqet-ir@.service"}
	fwMock := makeIsolatedFirewallMock()

	opts := UninstallOptions{
		DryRun:         true,
		Purge:          true,
		ConfigDir:      fx.configDir,
		UnitPath:       fx.unitPath,
		StateDir:       fx.stateDir,
		BinaryPath:     fx.binaryPath,
		Systemd:        sd,
		Firewall:       firewall.NewManager(fwMock),
		ExecutablePath: func() (string, error) { return "/tmp/not-standard-bin/testbin", nil },
	}

	res, err := Uninstall(context.Background(), opts)
	if err != nil {
		t.Fatalf("Uninstall(dry-run) error: %v", err)
	}
	if !res.DryRun || res.Plan == nil {
		t.Fatalf("expected DryRun=true and non-nil Plan, got %+v", res)
	}

	wantUnits := []string{
		"paqet-ir@eu01.service",
		"paqet-ir@node02.service",
		"paqet-ir@orphan01.service",
		"paqet-ir@orphan02.service",
	}
	if !slices.Equal(res.Plan.SystemdUnits, wantUnits) {
		t.Fatalf("plan.SystemdUnits = %v, want %v", res.Plan.SystemdUnits, wantUnits)
	}
	wantOrphans := []string{"paqet-ir@orphan01.service", "paqet-ir@orphan02.service"}
	if !slices.Equal(res.Plan.OrphanedUnits, wantOrphans) {
		t.Fatalf("plan.OrphanedUnits = %v, want %v", res.Plan.OrphanedUnits, wantOrphans)
	}
	if !res.Plan.RemoveConfigDir || len(res.Plan.ConfigFiles) != 2 {
		t.Fatalf("expected RemoveConfigDir=true and 2 YAML files, got remove=%v files=%v", res.Plan.RemoveConfigDir, res.Plan.ConfigFiles)
	}
	if len(res.Plan.FirewallArtifacts) != 3 {
		t.Fatalf("expected 3 firewall artifacts, got %v", res.Plan.FirewallArtifacts)
	}

	// Verify ZERO filesystem deletions occurred.
	for _, p := range []string{fx.configDir, filepath.Join(fx.configDir, "eu01.yaml"), fx.unitPath, fx.wantsLink, fx.stateDir, fx.binaryPath} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("dry-run unexpectedly modified %s: %v", p, err)
		}
	}
	// Verify ZERO mutating systemd actions.
	for _, act := range sd.actions {
		if !strings.HasPrefix(act, "list-units:") {
			t.Fatalf("dry-run executed mutating systemd action: %s", act)
		}
	}
	// Verify ZERO mutating firewall calls.
	for _, call := range fwMock.calls {
		if slices.Contains(call, "delete") || slices.Contains(call, "-D") || slices.Contains(call, "-F") || slices.Contains(call, "-X") {
			t.Fatalf("dry-run executed mutating firewall command: %v", call)
		}
	}

	var buf bytes.Buffer
	FormatUninstallPlan(&buf, res.Plan, true)
	summary := buf.String()
	for _, want := range []string{
		"DRY RUN",
		"paqet-ir@orphan01.service (orphaned)",
		"nft: table inet paqet_ir_eu01",
		"iptables: filter/PAQET_IR_ORPHAN02_RST",
		"DELETE " + fx.configDir,
		fx.binaryPath,
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestUninstall_DefaultKeepConfig_OrderAndIsolation(t *testing.T) {
	fx := setupUninstallFixture(t, true)
	baseSD := newFakeSystemd(true)
	baseSD.units = []string{"paqet-ir@eu01.service", "paqet-ir@orphan01.service", "sshd.service"}
	// Benign "not loaded" error on reset-failed must be ignored cleanly.
	baseSD.resetFailedErr = errors.New("systemctl reset-failed paqet-ir@*.service: exit status 1 (Unit paqet-ir@*.service not loaded.)")

	var events []string
	var mu sync.Mutex
	record := func(e string) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}

	fwMock := makeIsolatedFirewallMock()
	origRun := fwMock.runFn
	fwMock.runFn = func(name string, args []string) (string, string, error) {
		if name == "nft" && len(args) >= 2 && args[0] == "delete" {
			record("fw:delete:" + args[len(args)-1])
			// Unit file, state dir, config dir, binary must STILL exist during Step 2.
			for _, p := range []string{fx.unitPath, fx.stateDir, fx.configDir, fx.binaryPath} {
				if _, err := os.Lstat(p); err != nil {
					t.Errorf("path %s deleted too early before firewall cleanup: %v", p, err)
				}
			}
		}
		return origRun(name, args)
	}

	sd := &orderedSystemd{
		fakeSystemd: baseSD,
		onDisableStop: func(unit string) {
			record("sd:disable-stop:" + unit)
			// Unit file and binary must STILL exist during Step 1.
			if _, err := os.Lstat(fx.unitPath); err != nil {
				t.Errorf("unit file deleted before stop/disable of %s", unit)
			}
			if _, err := os.Lstat(fx.binaryPath); err != nil {
				t.Errorf("binary deleted before stop/disable of %s", unit)
			}
		},
		onDaemonReload: func() {
			record("sd:daemon-reload")
			// Unit file must ALREADY be removed before daemon-reload in Step 3.
			if _, err := os.Lstat(fx.unitPath); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("expected template unit file removed before daemon-reload, stat err=%v", err)
			}
			// State dir and binary must STILL exist during Step 3.
			if _, err := os.Lstat(fx.stateDir); err != nil {
				t.Errorf("state dir deleted before daemon-reload: %v", err)
			}
			if _, err := os.Lstat(fx.binaryPath); err != nil {
				t.Errorf("binary deleted before daemon-reload: %v", err)
			}
		},
		onResetFailed: func(pattern string) {
			record("sd:reset-failed:" + pattern)
			// Binary must STILL exist during Step 3.
			if _, err := os.Lstat(fx.binaryPath); err != nil {
				t.Errorf("binary deleted before reset-failed: %v", err)
			}
		},
	}

	res, err := Uninstall(context.Background(), UninstallOptions{
		ConfigDir:      fx.configDir,
		UnitPath:       fx.unitPath,
		StateDir:       fx.stateDir,
		BinaryPath:     fx.binaryPath,
		Systemd:        sd,
		Firewall:       firewall.NewManager(fwMock),
		ExecutablePath: func() (string, error) { return "/tmp/nonstandard/paqet-ir", nil },
	})
	if err != nil {
		t.Fatalf("Uninstall(default) error: %v", err)
	}

	// Verify execution order: all sd:disable-stop < all fw:delete < sd:daemon-reload < sd:reset-failed.
	lastStop := -1
	firstFW := -1
	lastFW := -1
	daemonReload := -1
	resetFailed := -1
	for i, ev := range events {
		switch {
		case strings.HasPrefix(ev, "sd:disable-stop:"):
			lastStop = i
		case strings.HasPrefix(ev, "fw:delete:"):
			if firstFW == -1 {
				firstFW = i
			}
			lastFW = i
		case ev == "sd:daemon-reload":
			daemonReload = i
		case strings.HasPrefix(ev, "sd:reset-failed:"):
			resetFailed = i
		}
	}
	if !(lastStop >= 0 && lastStop < firstFW && lastFW < daemonReload && daemonReload < resetFailed) {
		t.Fatalf("unexpected execution order %v (lastStop=%d firstFW=%d lastFW=%d reload=%d reset=%d)",
			events, lastStop, firstFW, lastFW, daemonReload, resetFailed)
	}

	// Verify removed items.
	for _, gone := range []string{fx.unitPath, fx.wantsLink, fx.stateDir, fx.binaryPath} {
		if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be deleted, stat err=%v", gone, err)
		}
	}
	// Verify default behavior KEEPS ConfigDir and all YAML files.
	for _, kept := range []string{fx.configDir, filepath.Join(fx.configDir, "eu01.yaml"), filepath.Join(fx.configDir, "node02.yaml")} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("expected default uninstall to KEEP %s, stat err=%v", kept, err)
		}
	}
	if res.KeptConfigDir != fx.configDir || res.RemovedConfigDir != "" {
		t.Errorf("unexpected config dir result: kept=%q removed=%q", res.KeptConfigDir, res.RemovedConfigDir)
	}
	// Verify non-paqet wants symlink was NEVER touched.
	if _, err := os.Lstat(filepath.Join(fx.unitDir, "multi-user.target.wants", "sshd.service")); err != nil {
		t.Errorf("non-paqet wants file was touched: %v", err)
	}
	// Verify non-paqet systemd unit was NEVER stopped/disabled.
	for _, act := range baseSD.actions {
		if strings.Contains(act, "sshd.service") {
			t.Fatalf("non-paqet unit sshd.service was touched: %s", act)
		}
	}
	// Verify non-paqet firewall tables/chains were NEVER touched.
	for _, call := range fwMock.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "flush ruleset") || strings.Contains(joined, "DOCKER-USER") || strings.Contains(joined, "table inet ufw") || strings.Contains(joined, "table inet filter") {
			t.Fatalf("non-paqet firewall artifact touched: %v", call)
		}
	}
}

func TestUninstall_PurgeDeletesConfigDir(t *testing.T) {
	fx := setupUninstallFixture(t, true)
	sd := newFakeSystemd(true)
	sd.units = []string{"paqet-ir@eu01.service"}
	fwMock := makeIsolatedFirewallMock()

	res, err := Uninstall(context.Background(), UninstallOptions{
		Purge:          true,
		ConfigDir:      fx.configDir,
		UnitPath:       fx.unitPath,
		StateDir:       fx.stateDir,
		BinaryPath:     fx.binaryPath,
		Systemd:        sd,
		Firewall:       firewall.NewManager(fwMock),
		ExecutablePath: func() (string, error) { return "/tmp/nonstandard/paqet-ir", nil },
	})
	if err != nil {
		t.Fatalf("Uninstall(--purge) error: %v", err)
	}
	if res.RemovedConfigDir != fx.configDir || res.KeptConfigDir != "" {
		t.Fatalf("expected RemovedConfigDir=%q, got removed=%q kept=%q", fx.configDir, res.RemovedConfigDir, res.KeptConfigDir)
	}
	if _, err := os.Lstat(fx.configDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be deleted with --purge, stat err=%v", fx.configDir, err)
	}
	if _, err := os.Lstat(fx.binaryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected binary %s to be deleted, stat err=%v", fx.binaryPath, err)
	}
}

func TestUninstall_OrphanedUnitsWithoutConfigDir(t *testing.T) {
	// ConfigDir does not exist at all, yet orphaned systemd units & firewall tables remain.
	fx := setupUninstallFixture(t, false)
	sd := newFakeSystemd(true)
	sd.units = []string{"paqet-ir@ghost01.service"}
	fwMock := makeIsolatedFirewallMock()

	res, err := Uninstall(context.Background(), UninstallOptions{
		ConfigDir:      fx.configDir,
		UnitPath:       fx.unitPath,
		StateDir:       fx.stateDir,
		BinaryPath:     fx.binaryPath,
		Systemd:        sd,
		Firewall:       firewall.NewManager(fwMock),
		ExecutablePath: func() (string, error) { return "/tmp/nonstandard/paqet-ir", nil },
	})
	if err != nil {
		t.Fatalf("Uninstall(orphans) error: %v", err)
	}
	wantStopped := []string{"paqet-ir@ghost01.service", "paqet-ir@orphan02.service"}
	if !slices.Equal(res.StoppedUnits, wantStopped) {
		t.Fatalf("StoppedUnits = %v, want %v", res.StoppedUnits, wantStopped)
	}
	if len(res.RemovedFirewall) != 3 {
		t.Fatalf("expected 3 orphaned firewall artifacts removed, got %v", res.RemovedFirewall)
	}
	if !res.DaemonReloaded || !res.ResetFailedRan {
		t.Fatalf("expected daemon-reload & reset-failed to run, got reload=%v reset=%v", res.DaemonReloaded, res.ResetFailedRan)
	}
}

func TestUninstall_RejectsConflictingPurgeAndKeepConfig(t *testing.T) {
	opts := UninstallOptions{Purge: true, KeepConfig: true}
	if _, err := PlanUninstall(context.Background(), opts); err == nil {
		t.Fatal("expected PlanUninstall to reject conflicting Purge + KeepConfig")
	}
	if _, err := Uninstall(context.Background(), opts); err == nil {
		t.Fatal("expected Uninstall to reject conflicting Purge + KeepConfig")
	}
}

func TestSystemdUnitFiltering(t *testing.T) {
	valid := []string{"paqet-ir@eu01.service", "paqet-ir@ir-02.service", "paqet-ir@node_1.service"}
	for _, u := range valid {
		if !IsPaqetInstanceUnit(u) {
			t.Errorf("IsPaqetInstanceUnit(%q) = false, want true", u)
		}
	}
	invalid := []string{"", "paqet-ir@.service", "sshd.service", "paqet-ir.service", "paqet-ir@bad/unit.service", "other-paqet-ir@eu01.service"}
	for _, u := range invalid {
		if IsPaqetInstanceUnit(u) {
			t.Errorf("IsPaqetInstanceUnit(%q) = true, want false", u)
		}
	}
}
