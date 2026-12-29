package manage

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// RunMenu launches the interactive Bubble Tea TUI when m.In and m.Out are interactive
// terminals (and TERM != "dumb"), automatically falling back to the numbered text menu
// on non-TTY/piped I/O.
func (m *Manager) RunMenu(ctx context.Context) error {
	if isInteractiveTTY(m.In, m.Out) {
		return m.RunTUI(ctx)
	}
	return m.runTextMenu(ctx)
}

func (m *Manager) runTextMenu(ctx context.Context) error {
	reader := bufio.NewReader(m.In)

	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		fmt.Fprintln(m.Out, "")
		fmt.Fprintln(m.Out, "==========================================")
		fmt.Fprintln(m.Out, "       paqet-ir Management Console")
		fmt.Fprintln(m.Out, "==========================================")
		fmt.Fprintf(m.Out, "Config dir: %s\n", m.ConfigDir)
		fmt.Fprintln(m.Out, "------------------------------------------")
		fmt.Fprintln(m.Out, "  1) View all instances & live status summary")
		fmt.Fprintln(m.Out, "  2) Create a new tunnel (init wizard)")
		fmt.Fprintln(m.Out, "  3) Switch KCP preset profile")
		fmt.Fprintln(m.Out, "  4) Switch IP family preference")
		fmt.Fprintln(m.Out, "  5) Start / Stop / Restart an instance")
		fmt.Fprintln(m.Out, "  6) Run doctor diagnostics (preflight / --live)")
		fmt.Fprintln(m.Out, "  7) Show Kharej pairing token (paqet-ir://...)")
		fmt.Fprintln(m.Out, "  8) View live logs (journalctl)")
		fmt.Fprintln(m.Out, "  9) Remove an instance cleanly")
		fmt.Fprintln(m.Out, " 10) Switch stealth mode (tls13_real / stateless_psk / auto)")
		fmt.Fprintln(m.Out, "  0) Exit")
		fmt.Fprintln(m.Out, "------------------------------------------")

		choice, ok := m.promptLine(reader, "Select an option [0-10]: ")
		if !ok {
			fmt.Fprintln(m.Out, "\nExiting paqet-ir management console.")
			return nil
		}

		switch choice {
		case "0", "q", "quit", "exit":
			fmt.Fprintln(m.Out, "Goodbye.")
			return nil
		case "1":
			m.menuListAndStatus(ctx, reader)
		case "2":
			m.menuInit(ctx, reader)
		case "3":
			m.menuSwitchProfile(ctx, reader)
		case "4":
			m.menuSwitchFamily(ctx, reader)
		case "5":
			m.menuServiceControl(ctx, reader)
		case "6":
			m.menuDoctor(ctx, reader)
		case "7":
			m.menuShowToken(ctx, reader)
		case "8":
			m.menuLogs(ctx, reader)
		case "9":
			m.menuRemove(ctx, reader)
		case "10":
			m.menuSwitchStealthMode(ctx, reader)
		default:
			fmt.Fprintf(m.Out, "Invalid option %q. Please enter 0-10.\n", choice)
		}
	}
}

func (m *Manager) menuListAndStatus(ctx context.Context, reader *bufio.Reader) {
	items, err := m.List(ctx)
	if err != nil {
		fmt.Fprintf(m.Out, "Error listing instances: %v\n", err)
		return
	}
	fmt.Fprintln(m.Out, "")
	FormatListTable(m.Out, items)
	if len(items) == 0 {
		return
	}
	ans, ok := m.promptLine(reader, "\nInspect detailed status for an instance (enter name or leave blank to return): ")
	if !ok || ans == "" {
		return
	}
	ds, err := m.GetStatus(ctx, ans)
	if err != nil {
		fmt.Fprintf(m.Out, "Error: %v\n", err)
		return
	}
	fmt.Fprintln(m.Out, "")
	FormatStatusText(m.Out, ds)
}

func (m *Manager) menuInit(ctx context.Context, reader *bufio.Reader) {
	fmt.Fprintln(m.Out, "\nLaunching paqet-ir init wizard...")
	if err := m.WizardRunner(ctx, m.ConfigDir, reader, m.Out); err != nil {
		fmt.Fprintf(m.Out, "Init wizard ended with error: %v\n", err)
	}
}

func (m *Manager) menuSwitchProfile(ctx context.Context, reader *bufio.Reader) {
	inst, ok := m.selectInstance(ctx, reader, "")
	if !ok {
		return
	}
	fmt.Fprintln(m.Out, "\nAvailable KCP preset profiles:")
	fmt.Fprintln(m.Out, "  1) eco        (metered Iran bandwidth, compact wnd=256, FEC off)")
	fmt.Fprintln(m.Out, "  2) balanced   (daily multi-user default, wnd=1024, FEC off)")
	fmt.Fprintln(m.Out, "  3) gaming     (low p99 jitter, 10ms tick, 4:1 FEC)")
	fmt.Fprintln(m.Out, "  4) throughput (max BDP bulk speed, wnd=2048, FEC off)")
	fmt.Fprintln(m.Out, "  5) rescue     (heavy loss / throttling, 10:3 FEC)")

	choice, ok := m.promptLine(reader, "Select profile [1-5 or name]: ")
	if !ok || choice == "" {
		return
	}
	prof := mapProfileChoice(choice)
	res, err := m.SwitchProfile(ctx, inst, prof)
	if err != nil {
		fmt.Fprintf(m.Out, "Error switching profile: %v\n", err)
		return
	}
	fmt.Fprintf(m.Out, "Updated %q profile: %s -> %s (%s)\n", res.Instance, res.OldValue, res.NewValue, res.ConfigPath)
	if res.ClearedOverride {
		fmt.Fprintln(m.Out, "Cleared previous custom transport.kcp overrides so preset takes full effect.")
	}
	if res.Restarted {
		if res.HealthVerified {
			fmt.Fprintf(m.Out, "Restarted %s and verified /healthz OK (rst_leaks=%d).\n", UnitName(res.Instance), res.RSTLeaks)
		} else {
			fmt.Fprintf(m.Out, "Restarted %s.\n", UnitName(res.Instance))
		}
	} else if res.Hint != "" {
		fmt.Fprintf(m.Out, "Note: %s\n", res.Hint)
	}
}

func (m *Manager) menuSwitchFamily(ctx context.Context, reader *bufio.Reader) {
	inst, ok := m.selectInstance(ctx, reader, "")
	if !ok {
		return
	}
	fmt.Fprintln(m.Out, "\nAvailable IP family modes:")
	fmt.Fprintln(m.Out, "  1) dual-v6 (dual-stack, prefer IPv6 with IPv4 failover)")
	fmt.Fprintln(m.Out, "  2) dual-v4 (dual-stack, prefer IPv4 with IPv6 failover)")
	fmt.Fprintln(m.Out, "  3) ipv6    (IPv6 only)")
	fmt.Fprintln(m.Out, "  4) ipv4    (IPv4 only)")

	choice, ok := m.promptLine(reader, "Select family [1-4 or name]: ")
	if !ok || choice == "" {
		return
	}
	fam := mapFamilyChoice(choice)
	res, err := m.SwitchFamily(ctx, inst, fam)
	if err != nil {
		fmt.Fprintf(m.Out, "Error switching family: %v\n", err)
		return
	}
	fmt.Fprintf(m.Out, "Updated %q IP family: %s -> %s (%s)\n", res.Instance, res.OldValue, res.NewValue, res.ConfigPath)
	if res.Restarted {
		if res.HealthVerified {
			fmt.Fprintf(m.Out, "Restarted %s and verified /healthz OK (rst_leaks=%d).\n", UnitName(res.Instance), res.RSTLeaks)
		} else {
			fmt.Fprintf(m.Out, "Restarted %s.\n", UnitName(res.Instance))
		}
	} else if res.Hint != "" {
		fmt.Fprintf(m.Out, "Note: %s\n", res.Hint)
	}
}

func (m *Manager) menuSwitchStealthMode(ctx context.Context, reader *bufio.Reader) {
	inst, ok := m.selectInstance(ctx, reader, "")
	if !ok {
		return
	}
	fmt.Fprintln(m.Out, "\nAvailable stealth wire modes:")
	fmt.Fprintln(m.Out, "  1) tls13_real    (real Shadow TCP + uTLS 1.3 handshake + Caddy decoy fallback)")
	fmt.Fprintln(m.Out, "  2) stateless_psk (zero-SYN, zero-ClientHello survival mode via 0-RTT PSK PSH+ACK)")
	fmt.Fprintln(m.Out, "  3) auto          (Kharej accepts both; Iran tries tls13_real and auto-falls back to stateless_psk)")

	choice, ok := m.promptLine(reader, "Select stealth mode [1-3 or name]: ")
	if !ok || choice == "" {
		return
	}
	sm := mapStealthModeChoice(choice)
	res, err := m.SwitchStealthMode(ctx, inst, sm)
	if err != nil {
		fmt.Fprintf(m.Out, "Error switching stealth mode: %v\n", err)
		return
	}
	fmt.Fprintf(m.Out, "Updated %q stealth mode: %s -> %s (%s)\n", res.Instance, res.OldValue, res.NewValue, res.ConfigPath)
	if res.Restarted {
		if res.HealthVerified {
			fmt.Fprintf(m.Out, "Restarted %s and verified /healthz OK (rst_leaks=%d).\n", UnitName(res.Instance), res.RSTLeaks)
		} else {
			fmt.Fprintf(m.Out, "Restarted %s.\n", UnitName(res.Instance))
		}
	} else if res.Hint != "" {
		fmt.Fprintf(m.Out, "Note: %s\n", res.Hint)
	}
}

func (m *Manager) menuServiceControl(ctx context.Context, reader *bufio.Reader) {
	inst, ok := m.selectInstance(ctx, reader, "")
	if !ok {
		return
	}
	fmt.Fprintln(m.Out, "\nService actions:")
	fmt.Fprintln(m.Out, "  1) start")
	fmt.Fprintln(m.Out, "  2) stop")
	fmt.Fprintln(m.Out, "  3) restart")

	choice, ok := m.promptLine(reader, "Select action [1-3]: ")
	if !ok || choice == "" {
		return
	}
	var action string
	switch strings.ToLower(choice) {
	case "1", "start":
		action = "start"
	case "2", "stop":
		action = "stop"
	case "3", "restart":
		action = "restart"
	default:
		fmt.Fprintf(m.Out, "Invalid action %q.\n", choice)
		return
	}
	if err := m.ServiceAction(ctx, inst, action); err != nil {
		fmt.Fprintf(m.Out, "Service %s failed: %v\n", action, err)
		return
	}
	fmt.Fprintf(m.Out, "Executed %s on %s (current state: %s).\n", action, UnitName(inst), m.Systemd.State(ctx, UnitName(inst)))
}

func (m *Manager) menuDoctor(ctx context.Context, reader *bufio.Reader) {
	inst, ok := m.selectInstance(ctx, reader, "")
	if !ok {
		return
	}
	cfg, _, err := m.LoadInstance(inst)
	if err != nil {
		fmt.Fprintf(m.Out, "Error loading instance %q: %v\n", inst, err)
		return
	}
	liveAns, ok := m.promptLine(reader, "Run live peer handshake probe (--live)? [y/N]: ")
	if !ok {
		return
	}
	live := strings.EqualFold(liveAns, "y") || strings.EqualFold(liveAns, "yes")
	fmt.Fprintln(m.Out, "")
	if err := m.DoctorRunner(ctx, cfg, live, m.Out); err != nil {
		fmt.Fprintf(m.Out, "Doctor completed with warnings/failures: %v\n", err)
	}
}

func (m *Manager) menuShowToken(ctx context.Context, reader *bufio.Reader) {
	inst, ok := m.selectInstance(ctx, reader, "kharej")
	if !ok {
		return
	}
	tok, err := m.ExportToken(ctx, inst, "", "")
	if err != nil {
		fmt.Fprintf(m.Out, "Error exporting token: %v\n", err)
		return
	}
	fmt.Fprintf(m.Out, "\nPairing token for %q:\n%s\n", inst, tok)
}

func (m *Manager) menuLogs(ctx context.Context, reader *bufio.Reader) {
	inst, ok := m.selectInstance(ctx, reader, "")
	if !ok {
		return
	}
	linesStr, ok := m.promptLine(reader, "Number of lines [100]: ")
	if !ok {
		return
	}
	lines := 100
	if linesStr != "" {
		if n, err := strconv.Atoi(linesStr); err == nil && n > 0 {
			lines = n
		}
	}
	followAns, ok := m.promptLine(reader, "Follow live logs (-f)? [y/N]: ")
	if !ok {
		return
	}
	follow := strings.EqualFold(followAns, "y") || strings.EqualFold(followAns, "yes")
	if err := m.Logs(ctx, inst, lines, follow, m.Out, m.ErrOut); err != nil {
		fmt.Fprintf(m.Out, "Error reading logs: %v\n", err)
	}
}

func (m *Manager) menuRemove(ctx context.Context, reader *bufio.Reader) {
	inst, ok := m.selectInstance(ctx, reader, "")
	if !ok {
		return
	}
	confirm, ok := m.promptLine(reader, fmt.Sprintf("Type %q to permanently remove instance %q (stops service, removes firewall rules, deletes YAML): ", inst, inst))
	if !ok || confirm != inst {
		fmt.Fprintln(m.Out, "Removal cancelled.")
		return
	}
	path, err := m.Remove(ctx, inst)
	if err != nil {
		fmt.Fprintf(m.Out, "Error removing instance %q: %v\n", inst, err)
		return
	}
	fmt.Fprintf(m.Out, "Removed instance %q cleanly (deleted %s).\n", inst, path)
}

func (m *Manager) selectInstance(ctx context.Context, reader *bufio.Reader, roleFilter string) (string, bool) {
	items, err := m.List(ctx)
	if err != nil {
		fmt.Fprintf(m.Out, "Error listing instances: %v\n", err)
		return "", false
	}

	var filtered []InstanceSummary
	for _, it := range items {
		if roleFilter != "" && it.Role != roleFilter {
			continue
		}
		filtered = append(filtered, it)
	}

	if len(filtered) == 0 {
		if roleFilter != "" {
			fmt.Fprintf(m.Out, "No %s instances found in %s.\n", roleFilter, m.ConfigDir)
		} else {
			fmt.Fprintf(m.Out, "No instances found in %s.\n", m.ConfigDir)
		}
		return "", false
	}

	fmt.Fprintln(m.Out, "\nInstances:")
	for i, it := range filtered {
		fmt.Fprintf(m.Out, "  %d) %s (%s, profile=%s, mode=%s, systemd=%s)\n",
			i+1, it.Instance, it.Role, it.Profile, it.ModePrefer, it.SystemdState)
	}

	ans, ok := m.promptLine(reader, "Select instance [number or name, blank to cancel]: ")
	if !ok || ans == "" {
		return "", false
	}
	if idx, err := strconv.Atoi(ans); err == nil && idx >= 1 && idx <= len(filtered) {
		return filtered[idx-1].Instance, true
	}
	for _, it := range filtered {
		if it.Instance == ans {
			return it.Instance, true
		}
	}
	fmt.Fprintf(m.Out, "Unknown instance selection %q.\n", ans)
	return "", false
}

func (m *Manager) promptLine(reader *bufio.Reader, prompt string) (string, bool) {
	fmt.Fprint(m.Out, prompt)
	line, err := reader.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && strings.TrimSpace(line) != "" {
			return strings.TrimSpace(line), true
		}
		return "", false
	}
	return strings.TrimSpace(line), true
}

func mapProfileChoice(choice string) string {
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "1":
		return "eco"
	case "2":
		return "balanced"
	case "3":
		return "gaming"
	case "4":
		return "throughput"
	case "5":
		return "rescue"
	default:
		return strings.ToLower(strings.TrimSpace(choice))
	}
}

func mapFamilyChoice(choice string) string {
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "1":
		return FamilyDualV6
	case "2":
		return FamilyDualV4
	case "3":
		return FamilyIPv6
	case "4":
		return FamilyIPv4
	default:
		return strings.ToLower(strings.TrimSpace(choice))
	}
}

func mapStealthModeChoice(choice string) string {
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "1":
		return "tls13_real"
	case "2":
		return "stateless_psk"
	case "3":
		return "auto"
	default:
		return strings.ToLower(strings.TrimSpace(choice))
	}
}
