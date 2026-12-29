package main

import (
	"context"
	"fmt"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"paqet/internal/firewall"
	"paqet/internal/irconfig"
)

func newFwCmd() *cobra.Command {
	fwCmd := &cobra.Command{
		Use:   "fw",
		Short: "Manage per-instance atomic nftables/iptables firewall rules",
		Long:  "Applies, removes, or displays strictly peer- and port-scoped NOTRACK and kernel-RST DROP rules without disturbing host firewall tables.",
	}

	fwCmd.AddCommand(newFwApplyCmd())
	fwCmd.AddCommand(newFwRemoveCmd())
	fwCmd.AddCommand(newFwShowCmd())

	return fwCmd
}

func newFwApplyCmd() *cobra.Command {
	var cfgPath string

	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Atomically apply per-instance firewall rules",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cfgPath == "" {
				return fmt.Errorf("-c / --config is required")
			}
			cfg, err := irconfig.Load(cfgPath)
			if err != nil {
				return err
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			if err := firewall.Apply(ctx, cfg); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "applied firewall rules for instance %q (%s)\n", cfg.Instance, firewall.TableName(cfg.Instance))
			return nil
		},
	}

	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "path to paqet-ir YAML config file (required)")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}

func newFwRemoveCmd() *cobra.Command {
	var cfgPath string

	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Cleanly remove per-instance firewall rules (idempotent)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cfgPath == "" {
				return fmt.Errorf("-c / --config is required")
			}
			cfg, err := irconfig.Load(cfgPath)
			if err != nil {
				return err
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			if err := firewall.Remove(ctx, cfg); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "removed firewall rules for instance %q (%s)\n", cfg.Instance, firewall.TableName(cfg.Instance))
			return nil
		},
	}

	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "path to paqet-ir YAML config file (required)")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}

func newFwShowCmd() *cobra.Command {
	var (
		cfgPath string
		backend string
	)

	cmd := &cobra.Command{
		Use:   "show",
		Short: "Render and print per-instance firewall rules without applying them",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cfgPath == "" {
				return fmt.Errorf("-c / --config is required")
			}
			cfg, err := irconfig.Load(cfgPath)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			switch strings.ToLower(strings.TrimSpace(backend)) {
			case "", firewall.BackendNFT:
				rules, err := firewall.RenderRules(cfg)
				if err != nil {
					return err
				}
				fmt.Fprint(out, rules)
				if !strings.HasSuffix(rules, "\n") {
					fmt.Fprintln(out)
				}
				return nil
			case firewall.BackendIPTables:
				v4Cmds, v6Cmds, err := firewall.RenderIPTables(cfg)
				if err != nil {
					return err
				}
				for _, args := range v4Cmds {
					fmt.Fprintln(out, strings.Join(args, " "))
				}
				for _, args := range v6Cmds {
					fmt.Fprintln(out, strings.Join(args, " "))
				}
				return nil
			default:
				return fmt.Errorf("unsupported --backend %q (must be %q or %q)", backend, firewall.BackendNFT, firewall.BackendIPTables)
			}
		},
	}

	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "path to paqet-ir YAML config file (required)")
	cmd.Flags().StringVar(&backend, "backend", firewall.BackendNFT, "firewall backend format to render: nft or iptables")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}
