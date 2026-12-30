//go:build linux

package wizard

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/pairing"
)

func sendKey(m wizardTUIModel, msg tea.KeyMsg) (wizardTUIModel, tea.Cmd) {
	next, cmd := m.Update(msg)
	return next.(wizardTUIModel), cmd
}

func typeAndEnter(m wizardTUIModel, s string) (wizardTUIModel, tea.Cmd) {
	if s != "" {
		m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)})
	}
	return sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
}

func pressRune(m wizardTUIModel, r rune) (wizardTUIModel, tea.Cmd) {
	return sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
}

func newTestNoColorRenderer() *lipgloss.Renderer {
	r := lipgloss.NewRenderer(&bytes.Buffer{})
	r.SetColorProfile(termenv.Ascii)
	return r
}

func TestIsInteractiveTTY_NonTTYAndDumbTerm(t *testing.T) {
	if isInteractiveTTY(strings.NewReader("1\n"), &bytes.Buffer{}) {
		t.Fatal("expected non-file readers/writers not to be detected as TTY")
	}
	t.Setenv("TERM", "dumb")
	if isInteractiveTTY(os.Stdin, os.Stdout) {
		t.Fatal("expected TERM=dumb to disable TTY mode")
	}
}

func TestTUIWizard_KharejFlowArrowsHotkeysEscValidationAndReview(t *testing.T) {
	dir := t.TempDir()
	certPath := "/etc/paqet-ir/certs/edge.crt"
	keyPath := "/etc/paqet-ir/certs/edge.key"

	prober := &mockProber{
		readableFiles: map[string]bool{
			certPath: true,
			keyPath:  true,
		},
	}
	snap := netdisc.LinkSnapshot{
		InterfaceName: "eth0",
		IPv4: &netdisc.FamilyInfo{
			InterfaceName: "eth0",
			MTU:           1500,
			LocalIP:       netip.MustParseAddr("198.51.100.20"),
			PrefixLen:     24,
			GatewayIP:     netip.MustParseAddr("198.51.100.1"),
		},
		IPv6: &netdisc.FamilyInfo{
			InterfaceName: "eth0",
			MTU:           1500,
			LocalIP:       netip.MustParseAddr("2001:db8:2::20"),
			PrefixLen:     64,
			GatewayIP:     netip.MustParseAddr("fe80::1"),
		},
	}
	occupied := []OccupiedPort{
		{Protocol: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 443},
		{Protocol: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 2019},
	}
	certs := []DiscoveredCert{
		{Domain: "edge.example.net", CertPath: certPath, KeyPath: keyPath, Source: "caddy"},
	}

	m := newWizardTUIModel(dir, prober, snap, true, nil, occupied, nil, certs, nil, newTestNoColorRenderer(), true)

	// Verify initial view renders header, progress, topology badge, and NO_COLOR (zero ANSI colors).
	view := m.View()
	for _, want := range []string{"PAQET-IR INIT", "Step 1/", "IPv4 198.51.100.20/24", "/64 rot:OK", "occupied:2", "kharej", "iran"} {
		if !strings.Contains(view, want) {
			t.Errorf("initial TUI view missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "\x1b[38;") || strings.Contains(view, "\x1b[48;") {
		t.Errorf("expected NO_COLOR view to contain no ANSI color escapes")
	}

	// Arrow navigation on role step: down -> iran, up -> kharej, Enter -> selects kharej.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyDown})
	if m.cursor != 1 {
		t.Fatalf("expected cursor=1 after KeyDown, got %d", m.cursor)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyUp})
	if m.cursor != 0 {
		t.Fatalf("expected cursor=0 after KeyUp, got %d", m.cursor)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.step != stepInstance {
		t.Fatalf("expected stepInstance, got %v", m.step)
	}

	// Inline validation error for invalid slug.
	m, _ = typeAndEnter(m, "BAD SLUG!")
	if m.step != stepInstance || m.errMsg == "" {
		t.Fatalf("expected validation error on invalid slug, step=%v err=%q", m.step, m.errMsg)
	}
	// Clear via Ctrl+U and submit valid slug.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "edge-tui")
	if m.step != stepNetMode {
		t.Fatalf("expected stepNetMode, got %v", m.step)
	}

	// Number hotkey '1' selects dual -> advances to stepPreferIPv6.
	m, _ = pressRune(m, '1')
	if m.step != stepPreferIPv6 {
		t.Fatalf("expected stepPreferIPv6, got %v", m.step)
	}

	// Esc back navigation returns to stepNetMode and preserves state.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.step != stepNetMode {
		t.Fatalf("expected Esc to return to stepNetMode, got %v", m.step)
	}
	// Re-select dual via Enter, then confirm Prefer IPv6 via 'y'.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	m, _ = pressRune(m, 'y')
	if m.step != stepKharejTunnelPort {
		t.Fatalf("expected stepKharejTunnelPort, got %v", m.step)
	}

	// Live conflict check: port 443 is occupied -> must reject.
	m, _ = typeAndEnter(m, "443")
	if m.step != stepKharejTunnelPort || !strings.Contains(m.errMsg, "already in use") {
		t.Fatalf("expected occupied port 443 rejection, step=%v err=%q", m.step, m.errMsg)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "9443")
	if m.step != stepStealthMode {
		t.Fatalf("expected stepStealthMode, got %v", m.step)
	}

	// Number hotkey '1' -> auto stealth -> advances to discovered Caddy cert picker.
	m, _ = pressRune(m, '1')
	if m.step != stepKharejCertChoice {
		t.Fatalf("expected stepKharejCertChoice, got %v", m.step)
	}
	// Select discovered cert #1 via '1' -> advances to fallback addr.
	m, _ = pressRune(m, '1')
	if m.step != stepKharejFallbackAddr {
		t.Fatalf("expected stepKharejFallbackAddr, got %v", m.step)
	}
	// Bare port fallback 8443 -> normalizes to 127.0.0.1:8443.
	m, _ = typeAndEnter(m, "8443")
	if m.step != stepKharejAllowedTargets || m.state.fallbackAddr != "127.0.0.1:8443" {
		t.Fatalf("expected fallback 127.0.0.1:8443, step=%v val=%q", m.step, m.state.fallbackAddr)
	}

	// Bare port allowed target 2053 -> normalizes to 127.0.0.1:2053.
	m, _ = typeAndEnter(m, "2053")
	if m.step != stepProfile || len(m.state.allowedTargets) != 1 || m.state.allowedTargets[0] != "127.0.0.1:2053" {
		t.Fatalf("unexpected allowed targets: step=%v targets=%v", m.step, m.state.allowedTargets)
	}

	// Profile '4' = throughput.
	m, _ = pressRune(m, '4')
	if m.step != stepPeerIPv4 {
		t.Fatalf("expected stepPeerIPv4, got %v", m.step)
	}
	m, _ = typeAndEnter(m, "203.0.113.10")
	if m.step != stepPeerIPv6 {
		t.Fatalf("expected stepPeerIPv6, got %v", m.step)
	}
	m, _ = typeAndEnter(m, "2001:db8:1::10")
	if m.step != stepStatusEnabled {
		t.Fatalf("expected stepStatusEnabled, got %v", m.step)
	}

	// Enable status via 'y', test occupied 2019 rejection, then bare port 19101.
	m, _ = pressRune(m, 'y')
	if m.step != stepStatusListen {
		t.Fatalf("expected stepStatusListen, got %v", m.step)
	}
	m, _ = typeAndEnter(m, "2019")
	if m.step != stepStatusListen || !strings.Contains(m.errMsg, "conflicts with an occupied port") {
		t.Fatalf("expected occupied status 2019 rejection, step=%v err=%q", m.step, m.errMsg)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "19101")
	if m.step != stepAdvancedPrompt || m.state.statusListen != "127.0.0.1:19101" {
		t.Fatalf("expected normalized status listen 127.0.0.1:19101, step=%v val=%q", m.step, m.state.statusListen)
	}

	// Choose Advanced v2 via 'y' -> engine=v2 ('1'), multipath=stripe ('3'), cipher=chacha20poly1305 ('3'), firewall=ebpf ('2').
	m, _ = pressRune(m, 'y')
	if m.step != stepAdvEngine {
		t.Fatalf("expected stepAdvEngine, got %v", m.step)
	}
	m, _ = pressRune(m, '1') // v2
	m, _ = pressRune(m, '3') // stripe
	m, _ = pressRune(m, '3') // chacha20poly1305
	m, _ = pressRune(m, '2') // ebpf
	if m.step != stepReview {
		t.Fatalf("expected stepReview, got %v", m.step)
	}

	// Verify Review & Confirm card renders complete summary.
	revView := m.View()
	for _, want := range []string{
		"REVIEW & CONFIRM", "edge-tui", "kharej", "9443/tcp", "edge.example.net",
		"127.0.0.1:2053", "127.0.0.1:19101", "engine=v2", "profile=throughput", "multipath=stripe", "backend=ebpf",
	} {
		if !strings.Contains(revView, want) {
			t.Errorf("review view missing %q:\n%s", want, revView)
		}
	}

	// Confirm save -> exits cleanly with valid config & pairing token propagation.
	var cmd tea.Cmd
	m, cmd = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if !m.confirmed || m.aborted || cmd == nil {
		t.Fatalf("expected confirmed quit from review step, confirmed=%v aborted=%v", m.confirmed, m.aborted)
	}

	cfg, err := m.state.buildConfig()
	if err != nil {
		t.Fatalf("buildConfig failed: %v", err)
	}
	if !cfg.Network.Multipath.Enabled ||
		cfg.Network.Multipath.Mode != irconfig.MultipathModeStripe ||
		!cfg.Network.Multipath.BondDualStack {
		t.Fatalf("expected Kharej dual+multipath config to set bond_dual_stack=true, got %+v", cfg.Network.Multipath)
	}
	tok, err := pairing.FromKharejConfig(cfg, m.state.localV4, m.state.localV6)
	if err != nil {
		t.Fatalf("FromKharejConfig failed: %v", err)
	}
	if tok.EffectiveEngine() != irconfig.EngineV2 ||
		tok.EffectiveMultipathMode() != irconfig.MultipathModeStripe ||
		tok.EffectiveCipher() != irconfig.CipherChaCha20Poly1305 {
		t.Fatalf("unexpected pairing token from TUI Kharej config: %+v", tok)
	}
}

func TestTUIWizard_IranTokenImportAdvancedAndEscForwards(t *testing.T) {
	dir := t.TempDir()
	psk := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	tokStr, err := pairing.Encode(pairing.Token{
		V:               pairing.CurrentVersion,
		Instance:        "iran-tui",
		Mode:            irconfig.ModeDual,
		PreferIPv6:      true,
		PeerIPv4:        "198.51.100.20",
		PeerIPv6:        "2001:db8:2::20",
		TunnelPort:      9443,
		StealthMode:     irconfig.StealthModeAuto,
		Cipher:          irconfig.CipherAuto,
		SNI:             "edge.example.net",
		PSK:             psk,
		Profile:         irconfig.ProfileBalanced,
		Engine:          irconfig.EngineV2,
		MultipathMode:   irconfig.MultipathModeAuto,
		MTUIPv4:         irconfig.DefaultMTUIPv4,
		MTUIPv6:         irconfig.DefaultMTUIPv6,
		UTLSFingerprint: "chrome",
		ZeroChatter:     true,
	})
	if err != nil {
		t.Fatalf("pairing.Encode: %v", err)
	}

	snap := netdisc.LinkSnapshot{
		InterfaceName: "ens192",
		IPv4: &netdisc.FamilyInfo{
			InterfaceName: "ens192",
			MTU:           1500,
			LocalIP:       netip.MustParseAddr("203.0.113.10"),
			PrefixLen:     24,
			GatewayIP:     netip.MustParseAddr("203.0.113.1"),
		},
		IPv6: &netdisc.FamilyInfo{
			InterfaceName: "ens224",
			MTU:           1500,
			LocalIP:       netip.MustParseAddr("2001:db8:a:b::1"),
			PrefixLen:     64,
			GatewayIP:     netip.MustParseAddr("fe80::1"),
		},
	}

	m := newWizardTUIModel(dir, &mockProber{}, snap, true, nil, nil, nil, nil, nil, newTestNoColorRenderer(), true)

	// Verify split-NIC badge appears in topology bar.
	if !strings.Contains(m.View(), "split-NIC") {
		t.Fatalf("expected split-NIC badge in topology bar:\n%s", m.View())
	}

	// Select Iran via number hotkey '2'.
	m, _ = pressRune(m, '2')
	if m.step != stepIranToken {
		t.Fatalf("expected stepIranToken, got %v", m.step)
	}

	// Invalid token rejected inline.
	m, _ = typeAndEnter(m, "not-a-token")
	if m.step != stepIranToken || !strings.Contains(m.errMsg, "Invalid pairing token") {
		t.Fatalf("expected invalid token error, step=%v err=%q", m.step, m.errMsg)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, tokStr)
	if m.step != stepIranIPv6Rotation {
		t.Fatalf("expected stepIranIPv6Rotation for /64 host, got %v", m.step)
	}

	// Accept default /64 prefix via Enter -> stepProfile.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.step != stepProfile || m.state.ipv6RotationCIDR != "2001:db8:a:b::/64" {
		t.Fatalf("expected /64 rotation CIDR accepted, step=%v cidr=%q", m.step, m.state.ipv6RotationCIDR)
	}

	// Keep balanced profile -> Enter -> stepFwdName.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.step != stepFwdName {
		t.Fatalf("expected stepFwdName, got %v", m.step)
	}
	// Verify forward flow diagram is shown in help card.
	if !strings.Contains(m.View(), "Iran Xray Outbound") {
		t.Fatalf("expected forward flow explanation in stepFwdName view:\n%s", m.View())
	}

	// Configure forward with bare ports (18001 -> 28001), then test Esc back from stepFwdMore to edit target to 28002.
	m, _ = typeAndEnter(m, "vless-main")
	m, _ = pressRune(m, '1') // tcp
	m, _ = typeAndEnter(m, "18001")
	m, _ = typeAndEnter(m, "28001")
	if m.step != stepFwdMore || len(m.state.forwards) != 1 {
		t.Fatalf("expected stepFwdMore with 1 forward, step=%v len=%d", m.step, len(m.state.forwards))
	}

	// Press Esc from stepFwdMore -> pops last forward back into draftFwd at stepFwdTarget!
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.step != stepFwdTarget || len(m.state.forwards) != 0 || m.draftFwd.Listen != "127.0.0.1:18001" {
		t.Fatalf("expected Esc from stepFwdMore to edit forward target, step=%v len=%d draft=%+v", m.step, len(m.state.forwards), m.draftFwd)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "28002")
	if m.step != stepFwdMore || len(m.state.forwards) != 1 || m.state.forwards[0].Target != "127.0.0.1:28002" {
		t.Fatalf("expected edited forward target 127.0.0.1:28002, got %+v", m.state.forwards)
	}

	// No more forwards ('n') -> status disabled ('n') -> Advanced v2 ('y').
	m, _ = pressRune(m, 'n')
	m, _ = pressRune(m, 'n')
	m, _ = pressRune(m, 'y')
	if m.step != stepAdvDesyncStrategy {
		t.Fatalf("expected stepAdvDesyncStrategy, got %v", m.step)
	}

	// Desync: ttl_poison ('4') -> poison_mode: ttl ('1') -> poison_ttl: 6.
	m, _ = pressRune(m, '4')
	m, _ = pressRune(m, '1')
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "6")
	if m.step != stepAdvMultipathMode {
		t.Fatalf("expected stepAdvMultipathMode, got %v", m.step)
	}

	// Multipath: redundant ('4') -> bond_dual_stack ('y') -> ipv6_stripes: 3.
	m, _ = pressRune(m, '4')
	m, _ = pressRune(m, 'y')
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "3")
	if m.step != stepAdvPoolSessions {
		t.Fatalf("expected stepAdvPoolSessions, got %v", m.step)
	}

	// Pool sessions: 4, rotateMin: 15m, rotateMax: 30m, firewall: ebpf ('2'), engine: v2 ('1'), cipher: aes128gcm ('2').
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "4")
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "15m")
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlU})
	m, _ = typeAndEnter(m, "30m")
	m, _ = pressRune(m, '2') // ebpf
	m, _ = pressRune(m, '1') // v2
	m, _ = pressRune(m, '2') // aes128gcm
	if m.step != stepReview {
		t.Fatalf("expected stepReview, got %v", m.step)
	}

	// Confirm and verify final config.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if !m.confirmed {
		t.Fatalf("expected confirmed=true")
	}
	cfg, err := m.state.buildConfig()
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg.Stealth.Desync.Strategy != irconfig.DesyncStrategyTTLPoison ||
		cfg.Stealth.Desync.PoisonMode != irconfig.DesyncPoisonModeTTL ||
		cfg.Stealth.Desync.PoisonTTL != 6 ||
		cfg.Network.Multipath.Mode != irconfig.MultipathModeRedundant ||
		!cfg.Network.Multipath.BondDualStack ||
		cfg.Network.Multipath.IPv6Stripes != 3 ||
		cfg.Pool.Sessions != 4 ||
		cfg.Pool.RotateMinDuration.Duration != 15*time.Minute ||
		cfg.Pool.RotateMaxDuration.Duration != 30*time.Minute ||
		cfg.Firewall.Backend != irconfig.FirewallBackendEBPF ||
		cfg.Stealth.Cipher != irconfig.CipherAES128GCM {
		t.Fatalf("unexpected Iran TUI advanced config: %+v", cfg)
	}
}

func TestTUIWizard_OverwriteWarningAndCtrlCAbort(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "exists-node.yaml")
	if err := os.WriteFile(existing, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}

	snap := netdisc.LinkSnapshot{
		InterfaceName: "eth0",
		IPv4: &netdisc.FamilyInfo{
			InterfaceName: "eth0",
			MTU:           1500,
			LocalIP:       netip.MustParseAddr("198.51.100.80"),
			PrefixLen:     24,
			GatewayIP:     netip.MustParseAddr("198.51.100.1"),
		},
	}

	m := newWizardTUIModel(dir, &mockProber{}, snap, true, nil, nil, nil, nil, nil, newTestNoColorRenderer(), true)

	// Walk quickly to review with existing instance slug.
	m, _ = pressRune(m, '1') // kharej
	m, _ = typeAndEnter(m, "exists-node")
	m, _ = pressRune(m, '3') // ipv4
	m, _ = typeAndEnter(m, "9443")
	m, _ = pressRune(m, '3') // stateless_psk
	m, _ = typeAndEnter(m, "")
	m, _ = pressRune(m, '1') // balanced
	m, _ = typeAndEnter(m, "203.0.113.80")
	m, _ = pressRune(m, 'n') // status disabled
	m, _ = pressRune(m, 'n') // guided defaults
	if m.step != stepReview {
		t.Fatalf("expected stepReview, got %v", m.step)
	}

	// Overwrite warning must be rendered and default cursor must safely sit on "Go back" (cursor=1).
	view := m.View()
	if !strings.Contains(view, "already exists and will be overwritten") {
		t.Fatalf("expected overwrite warning in review card:\n%s", view)
	}
	if m.cursor != 1 {
		t.Fatalf("expected safe default cursor=1 (Go back) when overwriting, got %d", m.cursor)
	}

	// Pressing Enter at default cursor=1 returns to previous step instead of overwriting!
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.confirmed || m.step != stepAdvancedPrompt {
		t.Fatalf("expected Enter on safe default to go back to stepAdvancedPrompt, step=%v confirmed=%v", m.step, m.confirmed)
	}

	// Test Ctrl+C clean abort.
	var cmd tea.Cmd
	m, cmd = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlC})
	if !m.aborted || m.confirmed || cmd == nil {
		t.Fatalf("expected clean Ctrl+C abort, aborted=%v confirmed=%v", m.aborted, m.confirmed)
	}
}

func TestTUIWizard_IranManualStatelessPSKSkipsSNIAndSupportsJKKeys(t *testing.T) {
	dir := t.TempDir()
	psk := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	snap := netdisc.LinkSnapshot{
		InterfaceName: "eth0",
		IPv4: &netdisc.FamilyInfo{
			InterfaceName: "eth0",
			MTU:           1500,
			LocalIP:       netip.MustParseAddr("203.0.113.50"),
			PrefixLen:     24,
			GatewayIP:     netip.MustParseAddr("203.0.113.1"),
		},
	}

	m := newWizardTUIModel(dir, &mockProber{}, snap, true, nil, nil, nil, nil, nil, newTestNoColorRenderer(), true)

	// Vim j/k navigation on role step: j -> iran, Enter.
	m, _ = pressRune(m, 'j')
	if m.cursor != 1 {
		t.Fatalf("expected cursor=1 after 'j', got %d", m.cursor)
	}
	m, _ = pressRune(m, 'k')
	if m.cursor != 0 {
		t.Fatalf("expected cursor=0 after 'k', got %d", m.cursor)
	}
	m, _ = pressRune(m, 'j')
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.step != stepIranToken {
		t.Fatalf("expected stepIranToken, got %v", m.step)
	}

	// Empty token -> manual mode.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	m, _ = typeAndEnter(m, "iran-psk-tui")
	m, _ = pressRune(m, '3') // ipv4
	m, _ = typeAndEnter(m, "198.51.100.50")
	m, _ = typeAndEnter(m, "9443")
	if m.step != stepStealthMode {
		t.Fatalf("expected stepStealthMode, got %v", m.step)
	}
	// Select stateless_psk ('3') -> must skip stepSNI and jump directly to stepIranPSK!
	m, _ = pressRune(m, '3')
	if m.step != stepIranPSK {
		t.Fatalf("expected stepIranPSK (skipping SNI) after stateless_psk, got %v", m.step)
	}
	// Submit PSK -> must skip stepIranUTLS and jump directly to stepIranZeroChatter!
	m, _ = typeAndEnter(m, psk)
	if m.step != stepIranZeroChatter {
		t.Fatalf("expected stepIranZeroChatter after PSK in stateless_psk mode, got %v", m.step)
	}
	m, _ = pressRune(m, 'y') // zero_chatter
	m, _ = pressRune(m, '1') // balanced
	m, _ = typeAndEnter(m, "main")
	m, _ = pressRune(m, '1') // tcp
	m, _ = typeAndEnter(m, "18050")
	m, _ = typeAndEnter(m, "28050")
	m, _ = pressRune(m, 'n') // no more forwards
	m, _ = pressRune(m, 'n') // no status
	m, _ = pressRune(m, 'n') // guided defaults
	if m.step != stepReview {
		t.Fatalf("expected stepReview, got %v", m.step)
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if !m.confirmed {
		t.Fatalf("expected confirmed=true")
	}
	cfg, err := m.state.buildConfig()
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg.Stealth.Mode != irconfig.StealthModeStatelessPSK || cfg.Stealth.SNI != "" {
		t.Fatalf("expected stateless_psk with empty SNI, got mode=%q sni=%q", cfg.Stealth.Mode, cfg.Stealth.SNI)
	}
}
