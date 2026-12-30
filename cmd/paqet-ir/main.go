package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "paqet-ir",
		Short:         "Anti-DPI encrypted loopback tunnel for Iran <-> Kharej",
		Long:          "paqet-ir is a Linux anti-DPI encrypted loopback bridge combining real TLS 1.3 handshakes, Shadow TCP framing, KCP ARQ/FEC, smux v2, dual-stack failover, and zero-idle-chatter pooling.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(newVersionCmd())
	rootCmd.AddCommand(newRunCmd())
	rootCmd.AddCommand(newInitCmd())
	rootCmd.AddCommand(newDoctorCmd())
	rootCmd.AddCommand(newFwCmd())
	rootCmd.AddCommand(newListCmd())
	rootCmd.AddCommand(newStatusCmd())
	rootCmd.AddCommand(newProfileCmd())
	rootCmd.AddCommand(newFamilyCmd())
	rootCmd.AddCommand(newModeCmd())
	rootCmd.AddCommand(newTokenCmd())
	rootCmd.AddCommand(newLogsCmd())
	rootCmd.AddCommand(newRemoveCmd())
	rootCmd.AddCommand(newUninstallCmd())
	rootCmd.AddCommand(newManageCmd())

	return rootCmd
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
