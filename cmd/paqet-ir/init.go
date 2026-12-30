package main

import (
	"context"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"paqet/internal/wizard"
)

func newInitCmd() *cobra.Command {
	var (
		configDir string
		plain     bool
		noStart   bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Interactive zero-hardcode setup wizard for Kharej or Iran",
		Long:  "Auto-detects NICs, IPv4/IPv6 routes, occupied ports, and Caddy ACME certificates; launches an interactive TUI wizard (or numbered text fallback) to generate a validated YAML config and pairing token.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			_, err := wizard.Run(ctx, wizard.Options{
				ConfigDir: configDir,
				In:        cmd.InOrStdin(),
				Out:       cmd.OutOrStdout(),
				Plain:     plain,
				NoStart:   noStart,
			})
			return err
		},
	}

	cmd.Flags().StringVar(&configDir, "config-dir", wizard.DefaultConfigDir, "directory where <instance>.yaml will be written")
	cmd.Flags().BoolVar(&plain, "plain", false, "force numbered text wizard even on an interactive TTY")
	cmd.Flags().BoolVar(&noStart, "no-start", false, "skip the optional post-setup systemd enable/start prompt")
	return cmd
}
