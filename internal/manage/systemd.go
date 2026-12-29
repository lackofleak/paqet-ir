package manage

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// UnitName returns the systemd template unit name for a paqet-ir instance.
func UnitName(instance string) string {
	return fmt.Sprintf("paqet-ir@%s.service", instance)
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
		// If unit wasn't enabled, still ensure it is stopped.
		stopErr := runSystemctl(ctx, "stop", unit)
		if stopErr != nil && !strings.Contains(stopErr.Error(), "not loaded") {
			return fmt.Errorf("disable/stop %s: %w", unit, err)
		}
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
			return fmt.Errorf("systemctl %s: %w (%s)", strings.Join(args, " "), err, detail)
		}
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
