package main

import (
	"context"
	"fmt"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"paqet/internal/doctor"
	"paqet/internal/firewall"
	"paqet/internal/irconfig"
)

type firewallVerifierAdapter struct{}

func (firewallVerifierAdapter) VerifyApplied(ctx context.Context, cfg *irconfig.Config) (bool, string, error) {
	return firewall.VerifyApplied(ctx, cfg)
}

func newDoctorCmd() *cobra.Command {
	var (
		cfgPath string
		asJSON  bool
		live    bool
		timeout time.Duration
	)

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run preflight diagnostics for a paqet-ir instance",
		Long:  "Checks Linux capabilities, libpcap, config security, netdisc routes/MTU/offloads, TLS certs & SNI, port conflicts, firewall rules, and optional live peer handshake.",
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

			report, err := doctor.Run(ctx, cfg, doctor.Options{
				Live:     live,
				Timeout:  timeout,
				Firewall: firewallVerifierAdapter{},
			})
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				data, err := report.FormatJSON()
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "%s\n", data)
			} else {
				fmt.Fprint(out, report.FormatText())
			}

			if report.HasFailures() {
				return fmt.Errorf("doctor reported %d failing check(s)", report.Failed)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "path to paqet-ir YAML config file (required)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output diagnostic report as JSON")
	cmd.Flags().BoolVar(&live, "live", false, "run active peer TLS 1.3 / RST-canary handshake probe")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "timeout for network and live probe checks")
	_ = cmd.MarkFlagRequired("config")

	return cmd
}
