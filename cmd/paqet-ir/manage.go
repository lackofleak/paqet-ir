package main

import (
	"bufio"
	"context"
	"fmt"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"paqet/internal/manage"
)

func cmdSignalContext(cmd *cobra.Command) (context.Context, context.CancelFunc) {
	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	return signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
}

func newManagerForCmd(cmd *cobra.Command, configDir string) *manage.Manager {
	return manage.New(manage.Options{
		ConfigDir: configDir,
		In:        cmd.InOrStdin(),
		Out:       cmd.OutOrStdout(),
		ErrOut:    cmd.ErrOrStderr(),
	})
}

func newListCmd() *cobra.Command {
	var configDir string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all configured paqet-ir instances and their live status",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			mgr := newManagerForCmd(cmd, configDir)
			items, err := mgr.List(ctx)
			if err != nil {
				return err
			}
			manage.FormatListTable(cmd.OutOrStdout(), items)
			return nil
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	return cmd
}

func newStatusCmd() *cobra.Command {
	var (
		configDir string
		asJSON    bool
		watch     bool
		interval  time.Duration
	)

	cmd := &cobra.Command{
		Use:   "status <instance>",
		Short: "Display detailed live telemetry and systemd status for an instance",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			instance := args[0]
			mgr := newManagerForCmd(cmd, configDir)
			out := cmd.OutOrStdout()

			renderOnce := func() error {
				ds, err := mgr.GetStatus(ctx, instance)
				if err != nil {
					return err
				}
				return manage.RenderStatus(out, ds, asJSON)
			}

			if !watch {
				return renderOnce()
			}
			if interval <= 0 {
				interval = 2 * time.Second
			}

			for {
				if !asJSON {
					fmt.Fprintf(out, "\n--- %s (every %s, Ctrl-C to stop) ---\n", time.Now().Format(time.RFC3339), interval)
				}
				if err := renderOnce(); err != nil {
					return err
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(interval):
				}
			}
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output status as JSON")
	cmd.Flags().BoolVar(&watch, "watch", false, "continuously refresh live status")
	cmd.Flags().DurationVar(&interval, "interval", 2*time.Second, "refresh interval for --watch")
	return cmd
}

func newProfileCmd() *cobra.Command {
	var configDir string

	cmd := &cobra.Command{
		Use:   "profile <instance> <eco|balanced|gaming|throughput|rescue>",
		Short: "Switch an instance's KCP transport profile atomically",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			mgr := newManagerForCmd(cmd, configDir)
			res, err := mgr.SwitchProfile(ctx, args[0], args[1])
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Updated %q profile: %s -> %s (%s)\n", res.Instance, res.OldValue, res.NewValue, res.ConfigPath)
			if res.ClearedOverride {
				fmt.Fprintln(out, "Cleared previous transport.kcp overrides so preset takes full effect.")
			}
			if res.Restarted {
				if res.HealthVerified {
					fmt.Fprintf(out, "Restarted %s and verified /healthz OK (rst_leaks=%d).\n", manage.UnitName(res.Instance), res.RSTLeaks)
				} else {
					fmt.Fprintf(out, "Restarted %s.\n", manage.UnitName(res.Instance))
				}
			} else if res.Hint != "" {
				fmt.Fprintf(out, "Note: %s\n", res.Hint)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	return cmd
}

func newFamilyCmd() *cobra.Command {
	var configDir string

	cmd := &cobra.Command{
		Use:   "family <instance> <dual-v6|dual-v4|ipv6|ipv4>",
		Short: "Switch an instance's IPv6/IPv4 address family preference atomically",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			mgr := newManagerForCmd(cmd, configDir)
			res, err := mgr.SwitchFamily(ctx, args[0], args[1])
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Updated %q IP family: %s -> %s (%s)\n", res.Instance, res.OldValue, res.NewValue, res.ConfigPath)
			if res.Restarted {
				if res.HealthVerified {
					fmt.Fprintf(out, "Restarted %s and verified /healthz OK (rst_leaks=%d).\n", manage.UnitName(res.Instance), res.RSTLeaks)
				} else {
					fmt.Fprintf(out, "Restarted %s.\n", manage.UnitName(res.Instance))
				}
			} else if res.Hint != "" {
				fmt.Fprintf(out, "Note: %s\n", res.Hint)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	return cmd
}

func newModeCmd() *cobra.Command {
	var configDir string

	cmd := &cobra.Command{
		Use:   "mode <instance> <tls13_real|stateless_psk|auto>",
		Short: "Switch an instance's stealth wire mode atomically",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			mgr := newManagerForCmd(cmd, configDir)
			res, err := mgr.SwitchStealthMode(ctx, args[0], args[1])
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Updated %q stealth mode: %s -> %s (%s)\n", res.Instance, res.OldValue, res.NewValue, res.ConfigPath)
			if res.Restarted {
				if res.HealthVerified {
					fmt.Fprintf(out, "Restarted %s and verified /healthz OK (rst_leaks=%d).\n", manage.UnitName(res.Instance), res.RSTLeaks)
				} else {
					fmt.Fprintf(out, "Restarted %s.\n", manage.UnitName(res.Instance))
				}
			} else if res.Hint != "" {
				fmt.Fprintf(out, "Note: %s\n", res.Hint)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	return cmd
}

func newTokenCmd() *cobra.Command {
	var (
		configDir string
		localIPv4 string
		localIPv6 string
	)

	cmd := &cobra.Command{
		Use:   "token <instance>",
		Short: "Re-export the paqet-ir:// pairing token for a Kharej instance",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			mgr := newManagerForCmd(cmd, configDir)
			tok, err := mgr.ExportToken(ctx, args[0], localIPv4, localIPv6)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), tok)
			return nil
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	cmd.Flags().StringVar(&localIPv4, "local-ipv4", "", "override Kharej public IPv4 embedded in pairing token")
	cmd.Flags().StringVar(&localIPv6, "local-ipv6", "", "override Kharej public IPv6 embedded in pairing token")
	return cmd
}

func newLogsCmd() *cobra.Command {
	var (
		lines  int
		follow bool
	)

	cmd := &cobra.Command{
		Use:   "logs <instance>",
		Short: "View systemd journal logs for an instance",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			mgr := newManagerForCmd(cmd, manage.DefaultConfigDir)
			return mgr.Logs(ctx, args[0], lines, follow, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}

	cmd.Flags().IntVarP(&lines, "lines", "n", 100, "number of recent log lines to display")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "follow live journal output")
	return cmd
}

func newRemoveCmd() *cobra.Command {
	var (
		configDir string
		assumeYes bool
	)

	cmd := &cobra.Command{
		Use:   "remove <instance>",
		Short: "Stop/disable systemd service, remove isolated firewall rules, and delete instance YAML",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			instance := args[0]
			mgr := newManagerForCmd(cmd, configDir)

			if _, _, err := mgr.LoadInstance(instance); err != nil {
				return err
			}

			if !assumeYes {
				fmt.Fprintf(cmd.OutOrStdout(), "Remove instance %q (stops %s, deletes firewall table, deletes YAML)? [y/N]: ",
					instance, manage.UnitName(instance))
				reader := bufio.NewReader(cmd.InOrStdin())
				line, _ := reader.ReadString('\n')
				ans := strings.TrimSpace(line)
				if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
					fmt.Fprintln(cmd.OutOrStdout(), "Aborted.")
					return nil
				}
			}

			path, err := mgr.Remove(ctx, instance)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed instance %q cleanly (deleted %s).\n", instance, path)
			return nil
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	cmd.Flags().BoolVarP(&assumeYes, "yes", "y", false, "skip confirmation prompt")
	return cmd
}

func newManageCmd() *cobra.Command {
	var configDir string

	cmd := &cobra.Command{
		Use:   "manage",
		Short: "Launch the interactive SSH management console (TUI on TTY, text fallback)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := cmdSignalContext(cmd)
			defer stop()

			mgr := newManagerForCmd(cmd, configDir)
			return mgr.RunMenu(ctx)
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", manage.DefaultConfigDir, "directory containing <instance>.yaml files")
	return cmd
}
