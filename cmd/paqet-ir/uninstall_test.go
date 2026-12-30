package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"paqet/internal/firewall"
)

type cliMockSystemd struct {
	units         []string
	stopped       []string
	daemonReloads int
	resetFailed   []string
}

func (m *cliMockSystemd) IsAvailable() bool                       { return true }
func (m *cliMockSystemd) State(_ context.Context, _ string) string { return "active" }
func (m *cliMockSystemd) Start(_ context.Context, _ string) error  { return nil }
func (m *cliMockSystemd) Stop(_ context.Context, _ string) error   { return nil }
func (m *cliMockSystemd) Restart(_ context.Context, _ string) error { return nil }
func (m *cliMockSystemd) DisableAndStop(_ context.Context, unit string) error {
	m.stopped = append(m.stopped, unit)
	return nil
}
func (m *cliMockSystemd) Logs(_ context.Context, _ string, _ int, _ bool, _, _ io.Writer) error {
	return nil
}
func (m *cliMockSystemd) ListUnits(_ context.Context, _ string) ([]string, error) {
	return append([]string(nil), m.units...), nil
}
func (m *cliMockSystemd) DaemonReload(_ context.Context) error {
	m.daemonReloads++
	return nil
}
func (m *cliMockSystemd) ResetFailed(_ context.Context, pattern string) error {
	m.resetFailed = append(m.resetFailed, pattern)
	return nil
}

type cliMockFWRunner struct {
	bins  map[string]string
	calls [][]string
}

func (m *cliMockFWRunner) LookPath(name string) (string, error) {
	if p, ok := m.bins[name]; ok {
		return p, nil
	}
	return "", os.ErrNotExist
}

func (m *cliMockFWRunner) Run(_ context.Context, _ string, name string, args ...string) (string, string, error) {
	m.calls = append(m.calls, append([]string{name}, args...))
	if name == "nft" && len(args) == 2 && args[0] == "list" && args[1] == "tables" {
		return "table inet filter\ntable inet paqet_ir_ir02_test\n", "", nil
	}
	if name == "nft" && len(args) >= 2 && args[0] == "list" && args[1] == "table" {
		return "", "Error: No such file or directory", errors.New("exit status 1")
	}
	return "", "", nil
}

func makeCLIUninstallFixture(t *testing.T) (cfgDir, unitPath, stateDir, binPath string) {
	t.Helper()
	root := t.TempDir()
	cfgPath := writeTestIranConfig(t)
	cfgDir = filepath.Dir(cfgPath)
	unitPath = filepath.Join(root, "etc", "systemd", "system", "paqet-ir@.service")
	stateDir = filepath.Join(root, "var", "lib", "paqet-ir")
	binPath = filepath.Join(root, "usr", "local", "bin", "paqet-ir")

	for _, d := range []string{filepath.Dir(unitPath), stateDir, filepath.Dir(binPath)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write bin: %v", err)
	}
	return cfgDir, unitPath, stateDir, binPath
}

func TestUninstallCLI_RejectsConflictingFlags(t *testing.T) {
	var out bytes.Buffer
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"uninstall", "--purge", "--keep-config", "--dry-run"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "cannot be used together") {
		t.Fatalf("expected conflicting flags error, got err=%v", err)
	}
}

func TestUninstallCLI_RootCheckSkippedOnDryRunAndEnforcedOnRealRun(t *testing.T) {
	cfgDir, unitPath, stateDir, binPath := makeCLIUninstallFixture(t)
	sd := &cliMockSystemd{units: []string{"paqet-ir@ir02_test.service", "paqet-ir@orphan01.service"}}
	fwRunner := &cliMockFWRunner{bins: map[string]string{"nft": "/usr/sbin/nft"}}

	deps := uninstallCLIDeps{
		effectiveUID:   func() int { return 1000 }, // non-root
		unitPath:       unitPath,
		stateDir:       stateDir,
		binaryPath:     binPath,
		systemd:        sd,
		firewall:       firewall.NewManager(fwRunner),
		executablePath: func() (string, error) { return "/tmp/test/paqet-ir", nil },
	}

	// Non-root real execution must be rejected cleanly before touching anything.
	cmdFail := newUninstallCmdWithDeps(deps)
	cmdFail.SetOut(&bytes.Buffer{})
	cmdFail.SetErr(&bytes.Buffer{})
	cmdFail.SetArgs([]string{"--config-dir", cfgDir, "--yes"})
	if err := cmdFail.Execute(); err == nil || !strings.Contains(err.Error(), "root privileges") {
		t.Fatalf("expected root privileges error on non-root real execution, got: %v", err)
	}

	// Non-root --dry-run must succeed, print the plan, and modify NOTHING.
	var dryOut bytes.Buffer
	cmdDry := newUninstallCmdWithDeps(deps)
	cmdDry.SetOut(&dryOut)
	cmdDry.SetErr(&dryOut)
	cmdDry.SetArgs([]string{"--config-dir", cfgDir, "--dry-run"})
	if err := cmdDry.Execute(); err != nil {
		t.Fatalf("--dry-run failed for non-root: %v", err)
	}
	summary := dryOut.String()
	for _, want := range []string{
		"DRY RUN",
		"paqet-ir@ir02_test.service",
		"paqet-ir@orphan01.service (orphaned)",
		"nft: table inet paqet_ir_ir02_test",
		"KEEP " + cfgDir,
		binPath,
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, summary)
		}
	}
	if len(sd.stopped) != 0 {
		t.Fatalf("dry-run should not stop units: %v", sd.stopped)
	}
	if _, err := os.Lstat(binPath); err != nil {
		t.Fatalf("dry-run should not delete binary: %v", err)
	}
}

func TestUninstallCLI_ConfirmAbortAndYesPurge(t *testing.T) {
	t.Run("interactive_abort_changes_nothing", func(t *testing.T) {
		cfgDir, unitPath, stateDir, binPath := makeCLIUninstallFixture(t)
		sd := &cliMockSystemd{units: []string{"paqet-ir@ir02_test.service"}}
		fwRunner := &cliMockFWRunner{bins: map[string]string{"nft": "/usr/sbin/nft"}}

		cmd := newUninstallCmdWithDeps(uninstallCLIDeps{
			effectiveUID:   func() int { return 0 },
			unitPath:       unitPath,
			stateDir:       stateDir,
			binaryPath:     binPath,
			systemd:        sd,
			firewall:       firewall.NewManager(fwRunner),
			executablePath: func() (string, error) { return "/tmp/test/paqet-ir", nil },
		})
		var out bytes.Buffer
		cmd.SetIn(strings.NewReader("n\n"))
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"--config-dir", cfgDir})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("aborted uninstall returned error: %v", err)
		}
		if !strings.Contains(out.String(), "Proceed with surgical uninstall?") || !strings.Contains(out.String(), "Aborted.") {
			t.Fatalf("expected summary + prompt + Aborted, got:\n%s", out.String())
		}
		if len(sd.stopped) != 0 {
			t.Fatalf("aborted uninstall should not stop units: %v", sd.stopped)
		}
		if _, err := os.Lstat(binPath); err != nil {
			t.Fatalf("aborted uninstall should keep binary: %v", err)
		}
	})

	t.Run("default_yes_keeps_config", func(t *testing.T) {
		cfgDir, unitPath, stateDir, binPath := makeCLIUninstallFixture(t)
		sd := &cliMockSystemd{units: []string{"paqet-ir@ir02_test.service"}}
		fwRunner := &cliMockFWRunner{bins: map[string]string{"nft": "/usr/sbin/nft"}}

		cmd := newUninstallCmdWithDeps(uninstallCLIDeps{
			effectiveUID:   func() int { return 0 },
			unitPath:       unitPath,
			stateDir:       stateDir,
			binaryPath:     binPath,
			systemd:        sd,
			firewall:       firewall.NewManager(fwRunner),
			executablePath: func() (string, error) { return "/tmp/test/paqet-ir", nil },
		})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"--config-dir", cfgDir, "--keep-config", "-y"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("uninstall --keep-config -y failed: %v", err)
		}
		if _, err := os.Lstat(cfgDir); err != nil {
			t.Fatalf("expected config dir preserved: %v", err)
		}
		for _, gone := range []string{unitPath, stateDir, binPath} {
			if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s deleted, stat err=%v", gone, err)
			}
		}
		if !strings.Contains(out.String(), "Kept config dir:") {
			t.Errorf("expected kept config note in output:\n%s", out.String())
		}
	})

	t.Run("purge_yes_deletes_config", func(t *testing.T) {
		cfgDir, unitPath, stateDir, binPath := makeCLIUninstallFixture(t)
		sd := &cliMockSystemd{units: []string{"paqet-ir@ir02_test.service"}}
		fwRunner := &cliMockFWRunner{bins: map[string]string{"nft": "/usr/sbin/nft"}}

		cmd := newUninstallCmdWithDeps(uninstallCLIDeps{
			effectiveUID:   func() int { return 0 },
			unitPath:       unitPath,
			stateDir:       stateDir,
			binaryPath:     binPath,
			systemd:        sd,
			firewall:       firewall.NewManager(fwRunner),
			executablePath: func() (string, error) { return "/tmp/test/paqet-ir", nil },
		})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"--config-dir", cfgDir, "--purge", "--yes"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("uninstall --purge --yes failed: %v", err)
		}
		for _, gone := range []string{cfgDir, unitPath, stateDir, binPath} {
			if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s deleted under --purge, stat err=%v", gone, err)
			}
		}
		if !strings.Contains(out.String(), "Purged config dir:") {
			t.Errorf("expected purged config note in output:\n%s", out.String())
		}
	})
}
