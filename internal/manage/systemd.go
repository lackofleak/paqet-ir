package manage

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

const (
	systemdUnitPrefix = "paqet-ir@"
	systemdUnitSuffix = ".service"
	// SystemdInstanceGlob matches only paqet-ir template instance units.
	SystemdInstanceGlob = "paqet-ir@*.service"
)

// UnitName returns the systemd template unit name for a paqet-ir instance.
func UnitName(instance string) string {
	return fmt.Sprintf("paqet-ir@%s.service", instance)
}

// InstanceFromUnit extracts the instance name from a paqet-ir@<instance>.service
// unit name. It returns false for the template unit ("paqet-ir@.service") or any
// non-paqet-ir unit.
func InstanceFromUnit(unit string) (string, bool) {
	u := strings.TrimSpace(unit)
	if !strings.HasPrefix(u, systemdUnitPrefix) || !strings.HasSuffix(u, systemdUnitSuffix) {
		return "", false
	}
	inst := u[len(systemdUnitPrefix) : len(u)-len(systemdUnitSuffix)]
	if inst == "" || strings.ContainsAny(inst, "/\\ \t\r\n") {
		return "", false
	}
	return inst, true
}

// IsPaqetInstanceUnit reports whether unit is a concrete paqet-ir@<instance>.service
// unit (excluding the template unit paqet-ir@.service and any unrelated service).
func IsPaqetInstanceUnit(unit string) bool {
	_, ok := InstanceFromUnit(unit)
	return ok
}

// SystemdRunner abstracts systemctl and journalctl calls so management operations
// and the interactive menu can be unit-tested cleanly without a live systemd PID 1.
type SystemdRunner interface {
	IsAvailable() bool
	State(ctx context.Context, unit string) string
	Start(ctx context.Context, unit string) error
	Stop(ctx context.Context, unit string) error
	Restart(ctx context.Context, unit string) error
	DisableAndStop(ctx context.Context, unit string) error
	Logs(ctx context.Context, unit string, lines int, follow bool, out, errOut io.Writer) error
	ListUnits(ctx context.Context, pattern string) ([]string, error)
	DaemonReload(ctx context.Context) error
	ResetFailed(ctx context.Context, pattern string) error
}

// ExecSystemdRunner executes real systemctl and journalctl commands on Linux hosts.
type ExecSystemdRunner struct{}

// IsAvailable returns true when systemctl exists and systemd is active (/run/systemd/system).
func (ExecSystemdRunner) IsAvailable() bool {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

// State queries `systemctl is-active <unit>` and returns a normalized state string
// such as "active", "inactive", "failed", "activating", or "n/a".
func (r ExecSystemdRunner) State(ctx context.Context, unit string) string {
	if !r.IsAvailable() {
		return "n/a"
	}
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

// Start runs `systemctl start <unit>`.
func (r ExecSystemdRunner) Start(ctx context.Context, unit string) error {
	return runSystemctl(ctx, "start", unit)
}

// Stop runs `systemctl stop <unit>`.
func (r ExecSystemdRunner) Stop(ctx context.Context, unit string) error {
	return runSystemctl(ctx, "stop", unit)
}

// Restart runs `systemctl restart <unit>`.
func (r ExecSystemdRunner) Restart(ctx context.Context, unit string) error {
	return runSystemctl(ctx, "restart", unit)
}

// DisableAndStop runs `systemctl disable --now <unit>` (falling back to stop/disable cleanly).
func (r ExecSystemdRunner) DisableAndStop(ctx context.Context, unit string) error {
	if err := runSystemctl(ctx, "disable", "--now", unit); err != nil {
		if isBenignSystemdNotFound(err) {
			return nil
		}
		// If unit wasn't enabled, still ensure it is stopped.
		stopErr := runSystemctl(ctx, "stop", unit)
		if stopErr != nil && !isBenignSystemdNotFound(stopErr) {
			return fmt.Errorf("disable/stop %s: %w", unit, err)
		}
	}
	return nil
}

// ListUnits lists loaded and/or enabled paqet-ir instance service units matching
// pattern (defaults to paqet-ir@*.service), including orphaned units whose YAML
// configuration was already removed. Non-paqet units and the template unit
// itself (paqet-ir@.service) are never returned.
func (r ExecSystemdRunner) ListUnits(ctx context.Context, pattern string) ([]string, error) {
	if !r.IsAvailable() {
		return nil, nil
	}
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		pat = SystemdInstanceGlob
	}

	seen := make(map[string]struct{})
	addLines := func(out string) {
		for _, u := range parseSystemctlUnitLines(out) {
			if IsPaqetInstanceUnit(u) {
				seen[u] = struct{}{}
			}
		}
	}

	if out, err := runSystemctlOutput(ctx, "list-units", "--all", "--no-legend", "--no-pager", "--plain", pat); err == nil {
		addLines(out)
	} else if !isBenignSystemdNotFound(err) {
		return nil, err
	}

	// Also query unit files to catch enabled-but-unloaded template instances.
	if out, err := runSystemctlOutput(ctx, "list-unit-files", "--no-legend", "--no-pager", "--plain", pat); err == nil {
		addLines(out)
	} else if out != "" {
		addLines(out)
	}

	units := make([]string, 0, len(seen))
	for u := range seen {
		units = append(units, u)
	}
	sort.Strings(units)
	return units, nil
}

// DaemonReload runs `systemctl daemon-reload`.
func (r ExecSystemdRunner) DaemonReload(ctx context.Context) error {
	if !r.IsAvailable() {
		return nil
	}
	return runSystemctl(ctx, "daemon-reload")
}

// ResetFailed runs `systemctl reset-failed <pattern>` and ignores benign
// not-found / not-loaded errors.
func (r ExecSystemdRunner) ResetFailed(ctx context.Context, pattern string) error {
	if !r.IsAvailable() {
		return nil
	}
	args := []string{"reset-failed"}
	if p := strings.TrimSpace(pattern); p != "" {
		args = append(args, p)
	}
	if err := runSystemctl(ctx, args...); err != nil {
		if isBenignSystemdNotFound(err) {
			return nil
		}
		return err
	}
	return nil
}

// Logs streams `journalctl -u <unit> --no-pager -n <lines>` (with optional `-f`).
func (ExecSystemdRunner) Logs(ctx context.Context, unit string, lines int, follow bool, out, errOut io.Writer) error {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return fmt.Errorf("journalctl not found in PATH: %w", err)
	}
	if lines <= 0 {
		lines = 100
	}
	args := []string{"-u", unit, "--no-pager", "-n", strconv.Itoa(lines)}
	if follow {
		args = append(args, "-f")
	}
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	if out != nil {
		cmd.Stdout = out
	}
	if errOut != nil {
		cmd.Stderr = errOut
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("journalctl %s: %w", unit, err)
	}
	return nil
}

func runSystemctl(ctx context.Context, args ...string) error {
	_, err := runSystemctlOutput(ctx, args...)
	return err
}

func runSystemctlOutput(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(errBuf.String())
		if detail == "" {
			detail = strings.TrimSpace(outBuf.String())
		}
		if detail != "" {
			return outBuf.String(), fmt.Errorf("systemctl %s: %w (%s)", strings.Join(args, " "), err, detail)
		}
		return outBuf.String(), fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return outBuf.String(), nil
}

func parseSystemctlUnitLines(stdout string) []string {
	var units []string
	for _, line := range strings.Split(stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		units = append(units, fields[0])
	}
	return units
}

func isBenignSystemdNotFound(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "not loaded") ||
		strings.Contains(lower, "not found") ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "no units") ||
		strings.Contains(lower, "no matching")
}
