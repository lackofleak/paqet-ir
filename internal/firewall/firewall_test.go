package firewall

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"paqet/internal/irconfig"
)

func baseConfig(role, instance, mode string) *irconfig.Config {
	cfg := &irconfig.Config{
		Role:     role,
		Instance: instance,
		Network: irconfig.NetworkConfig{
			Mode:       mode,
			TunnelPort: 9443,
		},
	}
	if mode == irconfig.ModeDual || mode == irconfig.ModeIPv4 {
		cfg.Network.PeerIPv4 = "198.51.100.10"
	}
	if mode == irconfig.ModeDual || mode == irconfig.ModeIPv6 {
		cfg.Network.PeerIPv6 = "2001:db8:1::10"
	}
	return cfg
}

func TestTableAndChainName(t *testing.T) {
	cases := []struct {
		instance  string
		wantTable string
		wantChain string
	}{
		{"edge01", "paqet_ir_edge01", "PAQET_IR_EDGE01"},
		{"ir-02", "paqet_ir_ir_02", "PAQET_IR_IR_02"},
		{"Edge-Node_1", "paqet_ir_edge_node_1", "PAQET_IR_EDGE_NODE_1"},
		{"main-relay-01", "paqet_ir_main_relay_01", "PAQET_IR_MAIN_RELAY_01"},
	}

	for _, tc := range cases {
		if got := TableName(tc.instance); got != tc.wantTable {
			t.Errorf("TableName(%q) = %q, want %q", tc.instance, got, tc.wantTable)
		}
		if got := ChainName(tc.instance); got != tc.wantChain {
			t.Errorf("ChainName(%q) = %q, want %q", tc.instance, got, tc.wantChain)
		}
	}

	// Ensure 32-char max instance slugs stay within Linux xtables 28-char chain limit.
	longSlug := "a1234567890123456789012345678901"
	chains := resolveIPTChains(longSlug)
	for _, c := range []string{chains.rawPre, chains.rawOut, chains.rst} {
		if len(c) > maxIPTablesChainLen {
			t.Errorf("resolved chain %q length %d exceeds max %d", c, len(c), maxIPTablesChainLen)
		}
		if !strings.HasPrefix(c, "PAQET_IR_") {
			t.Errorf("resolved chain %q missing PAQET_IR_ prefix", c)
		}
	}
	if chains.rawPre == chains.rawOut || chains.rawPre == chains.rst || chains.rawOut == chains.rst {
		t.Errorf("resolved chains must be distinct: %+v", chains)
	}
}

func assertSafeNFTRuleset(t *testing.T, ruleset, tableName string) {
	t.Helper()

	lower := strings.ToLower(ruleset)
	if strings.Contains(lower, "flush ruleset") {
		t.Fatalf("ruleset must NEVER contain global 'flush ruleset':\n%s", ruleset)
	}
	if strings.Contains(lower, "iifname") || strings.Contains(lower, "oifname") {
		t.Fatalf("ruleset must NOT pin interface names (split-NIC safe):\n%s", ruleset)
	}
	wantPrefix := fmt.Sprintf("table inet %s {}\nflush table inet %s\n", tableName, tableName)
	if !strings.HasPrefix(ruleset, wantPrefix) {
		t.Fatalf("ruleset must start with idempotent table creation + table-scoped flush:\ngot:\n%s\nwant prefix:\n%s", ruleset, wantPrefix)
	}
	for _, want := range []string{
		"type filter hook prerouting priority raw - 10; policy accept;",
		"type filter hook output priority raw - 10; policy accept;",
		"type filter hook output priority filter - 10; policy accept;",
	} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("ruleset missing hook declaration %q:\n%s", want, ruleset)
		}
	}
}

func assertSafeIPTablesCommands(t *testing.T, cmds [][]string) {
	t.Helper()

	for _, cmd := range cmds {
		for i, arg := range cmd {
			if arg == "-i" || arg == "-o" {
				t.Fatalf("iptables command must NOT pin interfaces (split-NIC safe): %v", cmd)
			}
			if arg == "-F" {
				if i+1 >= len(cmd) || !strings.HasPrefix(cmd[i+1], "PAQET_IR_") {
					t.Fatalf("iptables command contains global/unsafe -F flush: %v", cmd)
				}
			}
			if arg == "-X" {
				if i+1 >= len(cmd) || !strings.HasPrefix(cmd[i+1], "PAQET_IR_") {
					t.Fatalf("iptables command contains global/unsafe -X delete: %v", cmd)
				}
			}
		}
	}
}

func TestRenderRules_KharejDualStack(t *testing.T) {
	cfg := baseConfig(irconfig.RoleKharej, "us-01", irconfig.ModeDual)
	ruleset, err := RenderRules(cfg)
	if err != nil {
		t.Fatalf("RenderRules error: %v", err)
	}

	assertSafeNFTRuleset(t, ruleset, "paqet_ir_us_01")

	expectedLines := []string{
		"ip saddr 198.51.100.10 tcp dport 9443 notrack",
		"ip6 saddr 2001:db8:1::10 tcp dport 9443 notrack",
		"ip daddr 198.51.100.10 tcp sport 9443 notrack",
		"ip6 daddr 2001:db8:1::10 tcp sport 9443 notrack",
		"ip daddr 198.51.100.10 tcp sport 9443 tcp flags & (rst) == rst drop",
		"ip6 daddr 2001:db8:1::10 tcp sport 9443 tcp flags & (rst) == rst drop",
	}
	for _, line := range expectedLines {
		if !strings.Contains(ruleset, line) {
			t.Errorf("Kharej dual-stack ruleset missing %q:\n%s", line, ruleset)
		}
	}
}

func TestRenderRules_IranDualStack(t *testing.T) {
	cfg := baseConfig(irconfig.RoleIran, "ir-02", irconfig.ModeDual)
	ruleset, err := RenderRules(cfg)
	if err != nil {
		t.Fatalf("RenderRules error: %v", err)
	}

	assertSafeNFTRuleset(t, ruleset, "paqet_ir_ir_02")

	expectedLines := []string{
		"ip saddr 198.51.100.10 tcp sport 9443 notrack",
		"ip6 saddr 2001:db8:1::10 tcp sport 9443 notrack",
		"ip daddr 198.51.100.10 tcp dport 9443 notrack",
		"ip6 daddr 2001:db8:1::10 tcp dport 9443 notrack",
		"ip daddr 198.51.100.10 tcp dport 9443 tcp flags & (rst) == rst drop",
		"ip6 daddr 2001:db8:1::10 tcp dport 9443 tcp flags & (rst) == rst drop",
	}
	for _, line := range expectedLines {
		if !strings.Contains(ruleset, line) {
			t.Errorf("Iran dual-stack ruleset missing %q:\n%s", line, ruleset)
		}
	}
}

func TestRenderRules_SingleStackAndIPv6CIDR(t *testing.T) {
	t.Run("kharej_ipv6_only", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleKharej, "v6exit", irconfig.ModeIPv6)
		ruleset, err := RenderRules(cfg)
		if err != nil {
			t.Fatalf("RenderRules error: %v", err)
		}
		assertSafeNFTRuleset(t, ruleset, "paqet_ir_v6exit")
		if strings.Contains(ruleset, "ip saddr ") || strings.Contains(ruleset, "ip daddr ") {
			t.Errorf("IPv6-only ruleset should not contain IPv4 rules:\n%s", ruleset)
		}
		if !strings.Contains(ruleset, "ip6 saddr 2001:db8:1::10 tcp dport 9443 notrack") {
			t.Errorf("missing IPv6 prerouting rule:\n%s", ruleset)
		}
		if !strings.Contains(ruleset, "ip6 daddr 2001:db8:1::10 tcp sport 9443 tcp flags & (rst) == rst drop") {
			t.Errorf("missing IPv6 rst_drop rule:\n%s", ruleset)
		}
	})

	t.Run("iran_ipv4_only", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleIran, "v4relay", irconfig.ModeIPv4)
		// Even if peer_ipv6 is populated, ipv4 mode must emit only IPv4 rules.
		cfg.Network.PeerIPv6 = "2001:db8:1::10"
		ruleset, err := RenderRules(cfg)
		if err != nil {
			t.Fatalf("RenderRules error: %v", err)
		}
		assertSafeNFTRuleset(t, ruleset, "paqet_ir_v4relay")
		if strings.Contains(ruleset, "ip6 ") {
			t.Errorf("IPv4-only ruleset should not contain IPv6 rules:\n%s", ruleset)
		}
		if !strings.Contains(ruleset, "ip saddr 198.51.100.10 tcp sport 9443 notrack") {
			t.Errorf("missing IPv4 prerouting rule:\n%s", ruleset)
		}
		if !strings.Contains(ruleset, "ip daddr 198.51.100.10 tcp dport 9443 tcp flags & (rst) == rst drop") {
			t.Errorf("missing IPv4 rst_drop rule:\n%s", ruleset)
		}
	})

	t.Run("kharej_ipv6_cidr_covering_peer", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleKharej, "edge01", irconfig.ModeDual)
		// Non-masked /64 covering peer_ipv6 (2001:db8:1::10)
		cfg.Network.IPv6RotationCIDR = "2001:db8:1::42/64"
		ruleset, err := RenderRules(cfg)
		if err != nil {
			t.Fatalf("RenderRules error: %v", err)
		}
		assertSafeNFTRuleset(t, ruleset, "paqet_ir_edge01")
		if !strings.Contains(ruleset, "ip6 saddr 2001:db8:1::/64 tcp dport 9443 notrack") {
			t.Errorf("expected masked /64 CIDR in prerouting:\n%s", ruleset)
		}
		if !strings.Contains(ruleset, "ip6 daddr 2001:db8:1::/64 tcp sport 9443 notrack") {
			t.Errorf("expected masked /64 CIDR in output:\n%s", ruleset)
		}
		if !strings.Contains(ruleset, "ip6 daddr 2001:db8:1::/64 tcp sport 9443 tcp flags & (rst) == rst drop") {
			t.Errorf("expected masked /64 CIDR in rst_drop:\n%s", ruleset)
		}
		if strings.Contains(ruleset, "2001:db8:1::10") {
			t.Errorf("expected covered peer_ipv6 not to duplicate /64 CIDR rule:\n%s", ruleset)
		}
	})

	t.Run("kharej_ipv6_cidr_disjoint_from_peer", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleKharej, "edge01", irconfig.ModeIPv6)
		cfg.Network.PeerIPv6 = "2001:db8:2::10"
		cfg.Network.IPv6RotationCIDR = "2001:db8:1::/64"
		ruleset, err := RenderRules(cfg)
		if err != nil {
			t.Fatalf("RenderRules error: %v", err)
		}
		if !strings.Contains(ruleset, "ip6 saddr 2001:db8:2::10 tcp dport 9443 notrack") ||
			!strings.Contains(ruleset, "ip6 saddr 2001:db8:1::/64 tcp dport 9443 notrack") {
			t.Errorf("expected both disjoint peer_ipv6 and CIDR:\n%s", ruleset)
		}
	})

	t.Run("iran_ipv6_cidr_peer", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleIran, "ir02", irconfig.ModeIPv6)
		cfg.Network.PeerIPv6 = ""
		cfg.Network.IPv6RotationCIDR = "2001:db8:9::/64"
		ruleset, err := RenderRules(cfg)
		if err != nil {
			t.Fatalf("RenderRules error: %v", err)
		}
		assertSafeNFTRuleset(t, ruleset, "paqet_ir_ir02")
		if !strings.Contains(ruleset, "ip6 saddr 2001:db8:9::/64 tcp sport 9443 notrack") ||
			!strings.Contains(ruleset, "ip6 daddr 2001:db8:9::/64 tcp dport 9443 tcp flags & (rst) == rst drop") {
			t.Errorf("expected Iran CIDR rules:\n%s", ruleset)
		}
	})
}

func TestRenderRules_ValidationErrors(t *testing.T) {
	badConfigs := []struct {
		name string
		cfg  *irconfig.Config
	}{
		{"nil_config", nil},
		{"bad_instance", baseConfig(irconfig.RoleKharej, "Bad Instance!", irconfig.ModeIPv4)},
		{"bad_role", baseConfig("proxy", "edge01", irconfig.ModeIPv4)},
		{"zero_port", func() *irconfig.Config {
			c := baseConfig(irconfig.RoleKharej, "edge01", irconfig.ModeIPv4)
			c.Network.TunnelPort = 0
			return c
		}()},
		{"missing_v4_in_dual", func() *irconfig.Config {
			c := baseConfig(irconfig.RoleKharej, "edge01", irconfig.ModeDual)
			c.Network.PeerIPv4 = ""
			return c
		}()},
		{"missing_v6_in_ipv6", func() *irconfig.Config {
			c := baseConfig(irconfig.RoleIran, "ir02", irconfig.ModeIPv6)
			c.Network.PeerIPv6 = ""
			return c
		}()},
		{"invalid_ipv4", func() *irconfig.Config {
			c := baseConfig(irconfig.RoleIran, "ir02", irconfig.ModeIPv4)
			c.Network.PeerIPv4 = "not-an-ip"
			return c
		}()},
		{"invalid_cidr_prefix_too_broad", func() *irconfig.Config {
			c := baseConfig(irconfig.RoleKharej, "edge01", irconfig.ModeIPv6)
			c.Network.IPv6RotationCIDR = "2001:db8::/48"
			return c
		}()},
		{"invalid_mode", baseConfig(irconfig.RoleKharej, "edge01", "v5")},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := RenderRules(tc.cfg); err == nil {
				t.Errorf("RenderRules(%s) succeeded, want error", tc.name)
			}
			if _, _, err := RenderIPTables(tc.cfg); err == nil {
				t.Errorf("RenderIPTables(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestRenderIPTables_AllModesAndSafety(t *testing.T) {
	t.Run("kharej_dual_stack_with_cidr", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleKharej, "edge01", irconfig.ModeDual)
		cfg.Network.IPv6RotationCIDR = "2001:db8:1::/64"

		v4, v6, err := RenderIPTables(cfg)
		if err != nil {
			t.Fatalf("RenderIPTables error: %v", err)
		}
		if len(v4) == 0 || len(v6) == 0 {
			t.Fatalf("expected both v4 and v6 commands, got v4=%d v6=%d", len(v4), len(v6))
		}
		assertSafeIPTablesCommands(t, v4)
		assertSafeIPTablesCommands(t, v6)

		wantV4 := [][]string{
			{"iptables", "-w", "-t", "raw", "-N", "PAQET_IR_EDGE01_RAW_PRE"},
			{"iptables", "-w", "-t", "raw", "-F", "PAQET_IR_EDGE01_RAW_PRE"},
			{"iptables", "-w", "-t", "raw", "-A", "PAQET_IR_EDGE01_RAW_PRE", "-s", "198.51.100.10", "-p", "tcp", "--dport", "9443", "-j", "CT", "--notrack"},
			{"iptables", "-w", "-t", "raw", "-I", "PREROUTING", "1", "-j", "PAQET_IR_EDGE01_RAW_PRE"},
			{"iptables", "-w", "-t", "raw", "-N", "PAQET_IR_EDGE01_RAW_OUT"},
			{"iptables", "-w", "-t", "raw", "-F", "PAQET_IR_EDGE01_RAW_OUT"},
			{"iptables", "-w", "-t", "raw", "-A", "PAQET_IR_EDGE01_RAW_OUT", "-d", "198.51.100.10", "-p", "tcp", "--sport", "9443", "-j", "CT", "--notrack"},
			{"iptables", "-w", "-t", "raw", "-I", "OUTPUT", "1", "-j", "PAQET_IR_EDGE01_RAW_OUT"},
			{"iptables", "-w", "-t", "filter", "-N", "PAQET_IR_EDGE01_RST"},
			{"iptables", "-w", "-t", "filter", "-F", "PAQET_IR_EDGE01_RST"},
			{"iptables", "-w", "-t", "filter", "-A", "PAQET_IR_EDGE01_RST", "-d", "198.51.100.10", "-p", "tcp", "--sport", "9443", "--tcp-flags", "RST", "RST", "-j", "DROP"},
			{"iptables", "-w", "-t", "filter", "-I", "OUTPUT", "1", "-j", "PAQET_IR_EDGE01_RST"},
		}
		if len(v4) != len(wantV4) {
			t.Fatalf("v4 cmd count = %d, want %d\ngot: %v", len(v4), len(wantV4), v4)
		}
		for i := range wantV4 {
			if !slices.Equal(v4[i], wantV4[i]) {
				t.Errorf("v4[%d] = %v, want %v", i, v4[i], wantV4[i])
			}
		}

		// Verify IPv6 CIDR rule uses ip6tables and /64 peer prefix.
		foundV6Pre := false
		foundV6RST := false
		for _, cmd := range v6 {
			if slices.Equal(cmd, []string{"ip6tables", "-w", "-t", "raw", "-A", "PAQET_IR_EDGE01_RAW_PRE", "-s", "2001:db8:1::/64", "-p", "tcp", "--dport", "9443", "-j", "CT", "--notrack"}) {
				foundV6Pre = true
			}
			if slices.Equal(cmd, []string{"ip6tables", "-w", "-t", "filter", "-A", "PAQET_IR_EDGE01_RST", "-d", "2001:db8:1::/64", "-p", "tcp", "--sport", "9443", "--tcp-flags", "RST", "RST", "-j", "DROP"}) {
				foundV6RST = true
			}
		}
		if !foundV6Pre || !foundV6RST {
			t.Errorf("expected ip6tables /64 pre & rst rules, got: %v", v6)
		}
	})

	t.Run("iran_ipv4_only", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleIran, "ir-02", irconfig.ModeIPv4)
		v4, v6, err := RenderIPTables(cfg)
		if err != nil {
			t.Fatalf("RenderIPTables error: %v", err)
		}
		if len(v4) == 0 || len(v6) != 0 {
			t.Fatalf("expected v4>0 and v6==0, got v4=%d v6=%d", len(v4), len(v6))
		}
		assertSafeIPTablesCommands(t, v4)
		foundPre := false
		foundRST := false
		for _, cmd := range v4 {
			if slices.Equal(cmd, []string{"iptables", "-w", "-t", "raw", "-A", "PAQET_IR_IR_02_RAW_PRE", "-s", "198.51.100.10", "-p", "tcp", "--sport", "9443", "-j", "CT", "--notrack"}) {
				foundPre = true
			}
			if slices.Equal(cmd, []string{"iptables", "-w", "-t", "filter", "-A", "PAQET_IR_IR_02_RST", "-d", "198.51.100.10", "-p", "tcp", "--dport", "9443", "--tcp-flags", "RST", "RST", "-j", "DROP"}) {
				foundRST = true
			}
		}
		if !foundPre || !foundRST {
			t.Errorf("Iran IPv4-only commands missing expected port directions: %v", v4)
		}
	})

	t.Run("iran_ipv6_only", func(t *testing.T) {
		cfg := baseConfig(irconfig.RoleIran, "ir02", irconfig.ModeIPv6)
		v4, v6, err := RenderIPTables(cfg)
		if err != nil {
			t.Fatalf("RenderIPTables error: %v", err)
		}
		if len(v4) != 0 || len(v6) == 0 {
			t.Fatalf("expected v4==0 and v6>0, got v4=%d v6=%d", len(v4), len(v6))
		}
		assertSafeIPTablesCommands(t, v6)
	})
}

type recordedCall struct {
	name  string
	args  []string
	stdin string
}

type mockRunner struct {
	bins  map[string]string
	calls []recordedCall
	runFn func(call recordedCall) (stdout, stderr string, err error)
}

func (m *mockRunner) LookPath(name string) (string, error) {
	if p, ok := m.bins[name]; ok {
		return p, nil
	}
	return "", fmt.Errorf("%s not found", name)
}

func (m *mockRunner) Run(_ context.Context, stdin string, name string, args ...string) (string, string, error) {
	call := recordedCall{
		name:  name,
		args:  slices.Clone(args),
		stdin: stdin,
	}
	m.calls = append(m.calls, call)
	if m.runFn != nil {
		return m.runFn(call)
	}
	return "", "", nil
}

func TestManager_NFT_ApplyVerifyRemove(t *testing.T) {
	cfg := baseConfig(irconfig.RoleKharej, "edge01", irconfig.ModeDual)
	wantRules, err := RenderRules(cfg)
	if err != nil {
		t.Fatalf("RenderRules: %v", err)
	}

	t.Run("apply_success", func(t *testing.T) {
		mr := &mockRunner{
			bins: map[string]string{"nft": "/usr/sbin/nft"},
		}
		mgr := NewManager(mr)
		if err := mgr.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply error: %v", err)
		}
		if len(mr.calls) != 1 {
			t.Fatalf("expected 1 nft call, got %d", len(mr.calls))
		}
		c := mr.calls[0]
		if c.name != "nft" || !slices.Equal(c.args, []string{"-f", "-"}) {
			t.Fatalf("unexpected call: %s %v", c.name, c.args)
		}
		if c.stdin != wantRules {
			t.Fatalf("stdin mismatch:\ngot:\n%s\nwant:\n%s", c.stdin, wantRules)
		}
	})

	t.Run("verify_applied_active_and_nft10_format", func(t *testing.T) {
		// nftables 1.0+ prints `tcp flags rst / rst drop`.
		liveOut := `table inet paqet_ir_edge01 {
	chain prerouting {
		type filter hook prerouting priority raw - 10; policy accept;
		ip saddr 198.51.100.10 tcp dport 9443 notrack
		ip6 saddr 2001:db8:1::10 tcp dport 9443 notrack
	}
	chain output {
		type filter hook output priority raw - 10; policy accept;
		ip daddr 198.51.100.10 tcp sport 9443 notrack
		ip6 daddr 2001:db8:1::10 tcp sport 9443 notrack
	}
	chain rst_drop {
		type filter hook output priority filter - 10; policy accept;
		ip daddr 198.51.100.10 tcp sport 9443 tcp flags rst / rst drop
		ip6 daddr 2001:db8:1::10 tcp sport 9443 tcp flags rst / rst drop
	}
}`
		mr := &mockRunner{
			bins: map[string]string{"nft": "/usr/sbin/nft"},
			runFn: func(call recordedCall) (string, string, error) {
				return liveOut, "", nil
			},
		}
		mgr := NewManager(mr)
		applied, detail, err := mgr.VerifyApplied(context.Background(), cfg)
		if err != nil {
			t.Fatalf("VerifyApplied error: %v", err)
		}
		if !applied || !strings.Contains(detail, "paqet_ir_edge01") {
			t.Fatalf("got applied=%v detail=%q, want true with table name", applied, detail)
		}
	})

	t.Run("verify_absent_and_incomplete_and_perm_denied", func(t *testing.T) {
		mrAbsent := &mockRunner{
			bins: map[string]string{"nft": "/usr/sbin/nft"},
			runFn: func(recordedCall) (string, string, error) {
				return "", "Error: No such file or directory\nlist table inet paqet_ir_edge01", errors.New("exit status 1")
			},
		}
		applied, detail, err := NewManager(mrAbsent).VerifyApplied(context.Background(), cfg)
		if err != nil || applied || !strings.Contains(detail, "not present") {
			t.Fatalf("absent check: applied=%v detail=%q err=%v", applied, detail, err)
		}

		mrIncomplete := &mockRunner{
			bins: map[string]string{"nft": "/usr/sbin/nft"},
			runFn: func(recordedCall) (string, string, error) {
				return "table inet paqet_ir_edge01 {\n\tchain prerouting {}\n}", "", nil
			},
		}
		applied, detail, err = NewManager(mrIncomplete).VerifyApplied(context.Background(), cfg)
		if err != nil || applied || !strings.Contains(detail, "incomplete") {
			t.Fatalf("incomplete check: applied=%v detail=%q err=%v", applied, detail, err)
		}

		mrPerm := &mockRunner{
			bins: map[string]string{"nft": "/usr/sbin/nft"},
			runFn: func(recordedCall) (string, string, error) {
				return "", "Error: Could not process rule: Operation not permitted", errors.New("exit status 1")
			},
		}
		applied, _, err = NewManager(mrPerm).VerifyApplied(context.Background(), cfg)
		if err == nil || applied {
			t.Fatalf("perm denied check: expected error, got applied=%v err=%v", applied, err)
		}
	})

	t.Run("remove_present_and_idempotent_absent", func(t *testing.T) {
		mrPresent := &mockRunner{
			bins: map[string]string{"nft": "/usr/sbin/nft"},
		}
		if err := NewManager(mrPresent).Remove(context.Background(), cfg); err != nil {
			t.Fatalf("Remove(present) error: %v", err)
		}
		if len(mrPresent.calls) != 2 {
			t.Fatalf("expected 2 nft calls (list + delete), got %d: %+v", len(mrPresent.calls), mrPresent.calls)
		}
		if !slices.Equal(mrPresent.calls[0].args, []string{"list", "table", "inet", "paqet_ir_edge01"}) ||
			!slices.Equal(mrPresent.calls[1].args, []string{"delete", "table", "inet", "paqet_ir_edge01"}) {
			t.Fatalf("unexpected remove calls: %+v", mrPresent.calls)
		}

		// Idempotent when already absent: no delete attempted, nil error.
		mrAbsent := &mockRunner{
			bins: map[string]string{"nft": "/usr/sbin/nft"},
			runFn: func(recordedCall) (string, string, error) {
				return "", "Error: No such file or directory", errors.New("exit status 1")
			},
		}
		if err := NewManager(mrAbsent).Remove(context.Background(), cfg); err != nil {
			t.Fatalf("Remove(absent) error: %v", err)
		}
		if len(mrAbsent.calls) != 1 {
			t.Fatalf("expected only list call when table absent, got %d: %+v", len(mrAbsent.calls), mrAbsent.calls)
		}
	})
}

func TestManager_IPTablesFallback_ApplyVerifyRemove(t *testing.T) {
	cfg := baseConfig(irconfig.RoleIran, "ir02", irconfig.ModeDual)
	bins := map[string]string{
		"iptables":  "/usr/sbin/iptables",
		"ip6tables": "/usr/sbin/ip6tables",
	}

	t.Run("first_apply_and_idempotent_reapply", func(t *testing.T) {
		// Stateful in-memory simulator for iptables/ip6tables chains & jumps.
		existingChains := map[string]bool{}
		existingJumps := map[string]bool{}

		mr := &mockRunner{
			bins: bins,
			runFn: func(call recordedCall) (string, string, error) {
				// Identify -N, -C, -I
				table := ""
				for i := 0; i < len(call.args); i++ {
					if call.args[i] == "-t" && i+1 < len(call.args) {
						table = call.args[i+1]
					}
				}
				for i := 0; i < len(call.args); i++ {
					switch call.args[i] {
					case "-N":
						key := call.name + ":" + table + ":" + call.args[i+1]
						if existingChains[key] {
							return "", "iptables: Chain already exists.", errors.New("exit status 1")
						}
						existingChains[key] = true
						return "", "", nil
					case "-C":
						builtin := call.args[i+1]
						target := call.args[len(call.args)-1]
						key := call.name + ":" + table + ":" + builtin + "->" + target
						if !existingJumps[key] {
							return "", "iptables: Bad rule (does a matching rule exist in that chain?).", errors.New("exit status 1")
						}
						return "", "", nil
					case "-I":
						builtin := call.args[i+1]
						target := call.args[len(call.args)-1]
						key := call.name + ":" + table + ":" + builtin + "->" + target
						existingJumps[key] = true
						return "", "", nil
					}
				}
				return "", "", nil
			},
		}

		mgr := NewManager(mr)
		// First apply: creates 6 chains and inserts 6 jumps (3 v4 + 3 v6).
		if err := mgr.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("first Apply error: %v", err)
		}
		if len(existingChains) != 6 || len(existingJumps) != 6 {
			t.Fatalf("expected 6 chains and 6 jumps, got chains=%d jumps=%d", len(existingChains), len(existingJumps))
		}

		// Collect all executed commands and verify zero global flushes or NIC pins.
		var execCmds [][]string
		for _, c := range mr.calls {
			execCmds = append(execCmds, append([]string{c.name}, c.args...))
		}
		assertSafeIPTablesCommands(t, execCmds)

		// Second apply: -N gets "Chain already exists", -C succeeds so ZERO -I calls run.
		callsBefore := len(mr.calls)
		if err := mgr.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("second Apply (idempotent) error: %v", err)
		}
		for _, c := range mr.calls[callsBefore:] {
			if slices.Contains(c.args, "-I") {
				t.Fatalf("idempotent re-apply should not insert duplicate jump: %s %v", c.name, c.args)
			}
		}
	})

	t.Run("verify_applied_fallback", func(t *testing.T) {
		mr := &mockRunner{
			bins: bins,
			runFn: func(call recordedCall) (string, string, error) {
				if slices.Contains(call.args, "-C") {
					return "", "", nil
				}
				if slices.Contains(call.args, "-S") {
					chain := call.args[len(call.args)-1]
					peer := "198.51.100.10"
					if call.name == "ip6tables" {
						peer = "2001:db8:1::10"
					}
					return fmt.Sprintf("-N %s\n-A %s -s %s -p tcp --sport 9443 -j CT --notrack\n", chain, chain, peer), "", nil
				}
				return "", "", nil
			},
		}
		applied, detail, err := NewManager(mr).VerifyApplied(context.Background(), cfg)
		if err != nil || !applied || !strings.Contains(detail, "PAQET_IR_IR02") {
			t.Fatalf("VerifyApplied fallback: applied=%v detail=%q err=%v", applied, detail, err)
		}

		// Missing jump -> applied=false, err=nil
		mrMissing := &mockRunner{
			bins: bins,
			runFn: func(call recordedCall) (string, string, error) {
				return "", "iptables: Bad rule (does a matching rule exist in that chain?).", errors.New("exit status 1")
			},
		}
		applied, detail, err = NewManager(mrMissing).VerifyApplied(context.Background(), cfg)
		if err != nil || applied || !strings.Contains(detail, "not present") {
			t.Fatalf("VerifyApplied missing jump: applied=%v detail=%q err=%v", applied, detail, err)
		}
	})

	t.Run("remove_present_and_absent_idempotent", func(t *testing.T) {
		jumpsPresent := map[string]bool{
			"iptables:raw:PREROUTING->PAQET_IR_IR02_RAW_PRE":  true,
			"iptables:raw:OUTPUT->PAQET_IR_IR02_RAW_OUT":      true,
			"iptables:filter:OUTPUT->PAQET_IR_IR02_RST":       true,
			"ip6tables:raw:PREROUTING->PAQET_IR_IR02_RAW_PRE": true,
			"ip6tables:raw:OUTPUT->PAQET_IR_IR02_RAW_OUT":     true,
			"ip6tables:filter:OUTPUT->PAQET_IR_IR02_RST":      true,
		}
		mr := &mockRunner{
			bins: bins,
			runFn: func(call recordedCall) (string, string, error) {
				table := ""
				for i := 0; i < len(call.args); i++ {
					if call.args[i] == "-t" && i+1 < len(call.args) {
						table = call.args[i+1]
					}
				}
				for i := 0; i < len(call.args); i++ {
					if call.args[i] == "-C" {
						key := call.name + ":" + table + ":" + call.args[i+1] + "->" + call.args[len(call.args)-1]
						if !jumpsPresent[key] {
							return "", "iptables: Bad rule (does a matching rule exist in that chain?).", errors.New("exit status 1")
						}
						return "", "", nil
					}
					if call.args[i] == "-D" {
						key := call.name + ":" + table + ":" + call.args[i+1] + "->" + call.args[len(call.args)-1]
						delete(jumpsPresent, key)
						return "", "", nil
					}
				}
				return "", "", nil
			},
		}

		if err := NewManager(mr).Remove(context.Background(), cfg); err != nil {
			t.Fatalf("Remove(present) error: %v", err)
		}
		if len(jumpsPresent) != 0 {
			t.Fatalf("not all jumps removed: %+v", jumpsPresent)
		}
		var execCmds [][]string
		for _, c := range mr.calls {
			execCmds = append(execCmds, append([]string{c.name}, c.args...))
		}
		assertSafeIPTablesCommands(t, execCmds)

		// Remove when chains and jumps are already absent must return nil.
		mrAbsent := &mockRunner{
			bins: bins,
			runFn: func(call recordedCall) (string, string, error) {
				return "", "iptables: No chain/target/match by that name.", errors.New("exit status 1")
			},
		}
		if err := NewManager(mrAbsent).Remove(context.Background(), cfg); err != nil {
			t.Fatalf("Remove(absent) error: %v", err)
		}
	})

	t.Run("no_firewall_backend_available", func(t *testing.T) {
		mrEmpty := &mockRunner{bins: map[string]string{}}
		if err := NewManager(mrEmpty).Apply(context.Background(), cfg); err == nil {
			t.Fatal("expected error when no firewall binary is present")
		}
	})
}
