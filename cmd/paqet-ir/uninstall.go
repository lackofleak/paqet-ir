package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"paqet/internal/manage"
)

type uninstallCLIDeps struct {
	effectiveUID   func() int
	unitPath       string
	stateDir       string
	binaryPath     string
	systemd        manage.SystemdRunner
	firewall       manage.FirewallCleaner
	executablePath func() (string, error)
}

func defaultUninstallCLIDeps() uninstallCLIDeps {
	return uninstallCLIDeps{
		effectiveUID: os.Geteuid,
	}
}

func newUninstallCmd() *cobra.Command {
	return newUninstallCmdWithDeps(defaultUninstallCLIDeps())
}

func newUninstallCmdWithDeps(deps uninstallCLIDeps) *cobra.Command {
	var (
		configDir  string
		dryRun     bool
		purge      bool
		keepConfig bool
		assumeYes  bool
	)

	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Surgically remove paqet-ir services, firewall rules, systemd unit, state, and binary",
		Long:  "Stops and disables all paqet-ir@*.service instances (including orphans), surgically removes only paqet_ir_* / PAQET_IR_* firewall rules without touching host firewalls, deletes the systemd template unit and runtime state, optionally purges /etc/paqet-ir configs (--purge), and removes the paqet-ir binary last.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if purge && keepConfig {
				return errors.New("--purge and --keep-config cannot be used together")
			}

			euidFn := deps.effectiveUID
			if euidFn == nil {
				euidFn = os.Geteuid
			}
			if !dryRun && euidFn() != 0 {
				return errors.New("paqet-ir uninstall requires root privileges (re-run with sudo, or pass --dry-run to preview)")
			}

			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			opts := manage.UninstallOptions{
				DryRun:         dryRun,
				Purge:          purge,
				KeepConfig:     keepConfig,
				ConfigDir:      configDir,
				UnitPath:       deps.unitPath,
				StateDir:       deps.stateDir,
				BinaryPath:     deps.binaryPath,
				Systemd:        deps.systemd,
				Firewall:       deps.firewall,
				ExecutablePath: deps.executablePath,
			}

			plan, err := manage.PlanUninstall(ctx, opts)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			manage.FormatUninstallPlan(out, plan, dryRun)

			if dryRun {
				return nil
			}

			if plan.IsEmpty() {
				fmt.Fprintln(out, "\nNothing to remove.")
				return nil
			}

			if !assumeYes {
				fmt.Fprintln(out)
				if purge {
					fmt.Fprintf(out, "Proceed with surgical uninstall and DELETE %s? [y/N]: ", plan.ConfigDir)
				} else {
					fmt.Fprint(out, "Proceed with surgical uninstall? [y/N]: ")
				}
				reader := bufio.NewReader(cmd.InOrStdin())
				line, _ := reader.ReadString('\n')
				ans := strings.TrimSpace(line)
				if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
					fmt.Fprintln(out, "Aborted.")
					return nil
				}
			}

			res, err := manage.ExecuteUninstall(ctx, opts, plan)
			if err != nil {
				return err
			}

			fmt.Fprintln(out)
			manage.FormatUninstallResult(out, res)
			return nil
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print exact removal plan and exit without modifying anything")
	cmd.Flags().BoolVar(&purge, "purge", false, "also delete config directory and all <instance>.yaml files")
	cmd.Flags().BoolVar(&keepConfig, "keep-config", false, "keep config directory and <instance>.yaml files (default)")
	cmd.Flags().BoolVarP(&assumeYes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}
