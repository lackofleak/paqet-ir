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
		evade   bool
		timeout time.Duration
	)

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run preflight diagnostics for a paqet-ir instance",
		Long:  "Checks Linux capabilities, pure-Go AF_PACKET TPACKET_V3, config security, netdisc routes/MTU/offloads, TLS certs & SNI, port conflicts, firewall rules, optional live peer handshake (--live), and v3.0 S-Tier evasion readiness (--evade).",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var cfg *irconfig.Config
			if cfgPath != "" {
				var err error
				cfg, err = irconfig.Load(cfgPath)
				if err != nil {
					return err
				}
			} else if !evade {
				return fmt.Errorf("-c / --config is required (or pass --evade for host S-Tier readiness check)")
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			report, err := doctor.Run(ctx, cfg, doctor.Options{
				Live:     live,
				Evade:    evade,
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

	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "path to paqet-ir YAML config file (required unless --evade)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output diagnostic report as JSON")
	cmd.Flags().BoolVar(&live, "live", false, "run active peer TLS 1.3 / RST-canary handshake probe")
	cmd.Flags().BoolVar(&evade, "evade", false, "run v3.0 S-Tier evasion readiness checks (AF_PACKET, HW AES, eBPF TCX, desync, dual-stack/IPv6 /64 multi-path)")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "timeout for network and live probe checks")

	return cmd
}
