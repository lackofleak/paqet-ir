package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"paqet/internal/doctor"
	"paqet/internal/irconfig"
)

func writeTestIranConfig(t *testing.T) string {
	t.Helper()
	cfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "ir02_test",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeDual,
			PeerIPv4:   "198.51.100.10",
			PeerIPv6:   "2001:db8:1::10",
			TunnelPort: 9443,
		},
		Stealth: irconfig.StealthConfig{
			SNI: "tunnel.example.com",
			PSK: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileBalanced,
		},
		Forwards: []irconfig.ForwardConfig{
			{
				Name:     "vless-main",
				Protocol: irconfig.ProtoTCP,
				Listen:   "127.0.0.1:18001",
				Target:   "127.0.0.1:28001",
			},
		},
		Status: irconfig.StatusConfig{
			Enabled: true,
			Listen:  "127.0.0.1:19101",
		},
	}
	path := filepath.Join(t.TempDir(), "ir02_test.yaml")
	if err := cfg.Save(path); err != nil {
		t.Fatalf("save test config: %v", err)
	}
	return path
}

func TestRootCmdHasPhase4Subcommands(t *testing.T) {
	root := newRootCmd()
	want := map[string]bool{
		"init":    false,
		"doctor":  false,
		"fw":      false,
		"run":     false,
		"version": false,
		"list":    false,
		"status":  false,
		"profile": false,
		"family":  false,
		"mode":    false,
		"token":   false,
		"logs":      false,
		"remove":    false,
		"uninstall": false,
		"manage":    false,
	}
	for _, c := range root.Commands() {
		if _, ok := want[c.Name()]; ok {
			want[c.Name()] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("expected subcommand %q on root command", name)
		}
	}
}

func TestFwShowNFTAndIPTables(t *testing.T) {
	cfgPath := writeTestIranConfig(t)

	// Default nft output
	var nftOut bytes.Buffer
	root := newRootCmd()
	root.SetOut(&nftOut)
	root.SetErr(&nftOut)
	root.SetArgs([]string{"fw", "show", "-c", cfgPath})
	if err := root.Execute(); err != nil {
		t.Fatalf("fw show (nft) failed: %v", err)
	}
	gotNFT := nftOut.String()
	if !strings.Contains(gotNFT, "table inet paqet_ir_ir02_test") {
		t.Errorf("expected nft table declaration in output, got:\n%s", gotNFT)
	}
	if strings.Contains(gotNFT, "flush ruleset") {
		t.Errorf("unexpected global flush ruleset in output:\n%s", gotNFT)
	}

	// iptables fallback output
	var iptOut bytes.Buffer
	root2 := newRootCmd()
	root2.SetOut(&iptOut)
	root2.SetErr(&iptOut)
	root2.SetArgs([]string{"fw", "show", "-c", cfgPath, "--backend", "iptables"})
	if err := root2.Execute(); err != nil {
		t.Fatalf("fw show (iptables) failed: %v", err)
	}
	gotIPT := iptOut.String()
	if !strings.Contains(gotIPT, "iptables -w -t raw") || !strings.Contains(gotIPT, "ip6tables -w -t filter") {
		t.Errorf("expected iptables/ip6tables rules in output, got:\n%s", gotIPT)
	}
	if strings.Contains(gotIPT, "iptables iptables") || strings.Contains(gotIPT, "ip6tables ip6tables") {
		t.Errorf("unexpected duplicated binary prefix in output:\n%s", gotIPT)
	}
}

func TestDoctorCLIJSONOutput(t *testing.T) {
	cfgPath := writeTestIranConfig(t)

	var out bytes.Buffer
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"doctor", "-c", cfgPath, "--json", "--timeout", "2s"})
	// Doctor may return a failure error on unprivileged dev hosts (missing root/firewall),
	// but stdout MUST always be a valid JSON doctor.Report.
	_ = root.Execute()

	var report doctor.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("expected valid JSON doctor report on stdout, got err=%v\nraw:\n%s", err, out.String())
	}
	if report.Instance != "ir02_test" || report.Role != irconfig.RoleIran {
		t.Errorf("unexpected report header: %+v", report)
	}
	if len(report.Checks) < 5 {
		t.Errorf("expected at least 5 doctor checks, got %d", len(report.Checks))
	}
}

func TestModeCLISubcommand(t *testing.T) {
	cfgPath := writeTestIranConfig(t)
	cfgDir := filepath.Dir(cfgPath)

	var out bytes.Buffer
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"mode", "ir02_test", "auto", "--config-dir", cfgDir})
	if err := root.Execute(); err != nil {
		t.Fatalf("paqet-ir mode auto failed: %v\noutput:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), `Updated "ir02_test" stealth mode: tls13_real -> auto`) {
		t.Fatalf("unexpected mode output:\n%s", out.String())
	}

	loaded, err := irconfig.Load(cfgPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if loaded.Stealth.Mode != irconfig.StealthModeAuto {
		t.Fatalf("expected stealth.mode=auto, got %q", loaded.Stealth.Mode)
	}

	// Reject invalid mode.
	rootBad := newRootCmd()
	rootBad.SetOut(&bytes.Buffer{})
	rootBad.SetErr(&bytes.Buffer{})
	rootBad.SetArgs([]string{"mode", "ir02_test", "invalid", "--config-dir", cfgDir})
	if err := rootBad.Execute(); err == nil {
		t.Fatal("expected error for invalid stealth mode")
	}
}
