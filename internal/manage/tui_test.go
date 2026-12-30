package manage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"paqet/internal/irconfig"
	"paqet/internal/pairing"
	"paqet/internal/status"
)

func TestIsInteractiveTTY_NonTTYAndDumbTerm(t *testing.T) {
	if isInteractiveTTY(strings.NewReader("0\n"), &bytes.Buffer{}) {
		t.Fatal("expected non-file readers/writers not to be detected as TTY")
	}
	t.Setenv("TERM", "dumb")
	if isInteractiveTTY(os.Stdin, os.Stdout) {
		t.Fatal("expected TERM=dumb to disable TTY mode")
	}
}

func runTUICmd(t *testing.T, model tuiModel, cmd tea.Cmd) tuiModel {
	t.Helper()
	if cmd == nil {
		return model
	}
	msg := cmd()
	if msg == nil {
		return model
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			if sub == nil {
				continue
			}
			subMsg := sub()
			if subMsg == nil {
				continue
			}
			// Skip timer ticks in synchronous unit tests.
			if _, isTick := subMsg.(tuiTickMsg); isTick {
				continue
			}
			if _, isClear := subMsg.(tuiToastClearMsg); isClear {
				continue
			}
			next, _ := model.Update(subMsg)
			model = next.(tuiModel)
		}
		return model
	}
	if _, isTick := msg.(tuiTickMsg); isTick {
		return model
	}
	if _, isClear := msg.(tuiToastClearMsg); isClear {
		return model
	}
	next, _ := model.Update(msg)
	return next.(tuiModel)
}

func TestTUIModel_DashboardActionsModalsAndNoColor(t *testing.T) {
	dir := t.TempDir()
	statusAddr := startFakeStatusServer(t,
		status.Snapshot{
			Instance:          "eu01",
			Role:              irconfig.RoleIran,
			Profile:           irconfig.ProfileBalanced,
			ActiveStealthMode: irconfig.StealthModeTLS13Real,
			ActiveFamily:      "ipv6",
			FailoverState:     "preferred_active",
			RSTCanaryOK:       true,
			RSTLeaks:          0,
			ActiveStreams:     7,
			TotalRotations:    3,
			Sessions: []status.SessionStatus{
				{
					ID:            "sess-1",
					Family:        "ipv6",
					StealthMode:   irconfig.StealthModeTLS13Real,
					LocalAddr:     "[2001:db8:1::1]:42000",
					RemoteAddr:    "[2001:db8:2::20]:9443",
					AgeSec:        float64(4*3600 + 12*60),
					ActiveStreams: 7,
					RTTMs:         28,
					BytesTx:       2 * 1024 * 1024,
					BytesRx:       1536 * 1024,
				},
			},
		},
		status.HealthResponse{OK: true, RSTCanaryOK: true},
		http.StatusOK,
	)

	if err := WriteConfigAtomic(filepath.Join(dir, "eu01.yaml"), makeIranConfig("eu01", statusAddr, true)); err != nil {
		t.Fatalf("seed eu01: %v", err)
	}
	if err := WriteConfigAtomic(filepath.Join(dir, "node02.yaml"), makeKharejConfig("node02", "203.0.113.60", "2001:db8:600::60")); err != nil {
		t.Fatalf("seed node02: %v", err)
	}

	sd := newFakeSystemd(true)
	sd.states[UnitName("eu01")] = "active"
	sd.states[UnitName("node02")] = "inactive"
	fw := &fakeFirewallRemover{}

	mgr := New(Options{
		ConfigDir:     dir,
		Systemd:       sd,
		Firewall:      fw,
		HealthTimeout: 2 * time.Second,
		DoctorRunner: func(_ context.Context, cfg *irconfig.Config, live bool, w io.Writer) error {
			fmt.Fprintf(w, "[PASS] os_privileges: ok for %s (live=%v)\n", cfg.Instance, live)
			return nil
		},
	})

	renderer := lipgloss.NewRenderer(&bytes.Buffer{})
	renderer.SetColorProfile(termenv.Ascii)
	m := newTUIModel(context.Background(), mgr, renderer, true)

	var logsInvokedUnit, initInvokedDir string
	m.buildLogsCmd = func(unit string) (*exec.Cmd, error) {
		logsInvokedUnit = unit
		return exec.Command("true"), nil
	}
	m.buildInitCmd = func(configDir string) (*exec.Cmd, error) {
		initInvokedDir = configDir
		return exec.Command("true"), nil
	}

	// Initial list load.
	m = runTUICmd(t, m, m.fetchListCmd())
	if len(m.items) != 2 {
		t.Fatalf("expected 2 instances loaded, got %d", len(m.items))
	}

	// Render main dashboard and verify header, table, BRIDGE, inspector, footer, and NO_COLOR.
	view := m.View()
	for _, want := range []string{
		"PAQET-IR", "1/2 active", "RST:0",
		"eu01", "18001->28001", "node02", "allow:28001",
		"INSPECTOR · eu01", "2.0 MiB", "1.5 MiB",
		"select", "sessions", "profile", "mode", "family", "service", "doctor", "logs", "token", "init", "remove", "refresh", "help", "quit",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("main TUI view missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "\x1b[38;") || strings.Contains(view, "\x1b[48;") {
		t.Errorf("expected NO_COLOR output to contain no ANSI color sequences")
	}

	// Press enter -> sessions detail view with formatted age & bytes.
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = runTUICmd(t, next.(tuiModel), cmd)
	if m.mode != viewSessions {
		t.Fatalf("expected viewSessions after enter, got %v", m.mode)
	}
	sessView := m.View()
	if !strings.Contains(sessView, "SESSIONS DETAIL · eu01") || !strings.Contains(sessView, "4h 12m") || !strings.Contains(sessView, "2.0 MiB") {
		t.Errorf("unexpected sessions detail view:\n%s", sessView)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(tuiModel)
	if m.mode != viewMain {
		t.Fatalf("expected return to viewMain after esc")
	}

	// Press 'p' -> profile picker -> choose '3' (gaming).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m = next.(tuiModel)
	if m.mode != viewPicker || m.picker.kind != pickerProfile {
		t.Fatalf("expected profile picker modal")
	}
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'3'}})
	m = runTUICmd(t, next.(tuiModel), cmd)
	if m.toast == nil || !strings.Contains(m.toast.text, "balanced -> gaming") {
		t.Fatalf("expected profile switch toast, got %+v", m.toast)
	}

	// Press 'm' -> stealth mode picker -> choose '1' (auto).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
	m = next.(tuiModel)
	if m.mode != viewPicker || m.picker.kind != pickerStealth {
		t.Fatalf("expected stealth picker modal")
	}
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
	m = runTUICmd(t, next.(tuiModel), cmd)
	if m.toast == nil || !strings.Contains(m.toast.text, "tls13_real -> auto") {
		t.Fatalf("expected stealth switch toast, got %+v", m.toast)
	}

	// Press 'f' -> family picker -> choose '2' (dual-v4).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	m = next.(tuiModel)
	if m.mode != viewPicker || m.picker.kind != pickerFamily {
		t.Fatalf("expected family picker modal")
	}
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	m = runTUICmd(t, next.(tuiModel), cmd)
	if m.toast == nil || !strings.Contains(m.toast.text, "dual-v6 -> dual-v4") {
		t.Fatalf("expected family switch toast, got %+v", m.toast)
	}

	// Press 's' -> service picker -> press enter (default restart).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = next.(tuiModel)
	if m.mode != viewPicker || m.picker.kind != pickerService {
		t.Fatalf("expected service picker modal")
	}
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = runTUICmd(t, next.(tuiModel), cmd)
	if m.toast == nil || !strings.Contains(m.toast.text, "Executed restart on paqet-ir@eu01.service") {
		t.Fatalf("expected service restart toast, got %+v", m.toast)
	}

	// Press 'd' -> doctor picker -> choose '1' (preflight).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = next.(tuiModel)
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
	m = runTUICmd(t, next.(tuiModel), cmd)
	if m.mode != viewDoctor || !strings.Contains(m.View(), "os_privileges: ok for eu01") {
		t.Fatalf("expected doctor output view, mode=%v", m.mode)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(tuiModel)

	// Press 't' on Iran instance -> warning toast (Kharej only).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	m = next.(tuiModel)
	if m.mode != viewMain || m.toast == nil || m.toast.severity != toastWarn {
		t.Fatalf("expected warning toast when exporting token on iran instance, got mode=%v toast=%+v", m.mode, m.toast)
	}

	// Press 'l' (live logs) & 'n' (init wizard) -> verify ExecProcess commands built & exit handled.
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	m = next.(tuiModel)
	if cmd == nil || logsInvokedUnit != UnitName("eu01") {
		t.Fatalf("expected ExecProcess cmd for logs of eu01, cmd=%v unit=%q", cmd, logsInvokedUnit)
	}
	next, _ = m.Update(tuiExecDoneMsg{label: "live logs (eu01)", err: nil})
	m = next.(tuiModel)

	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m = next.(tuiModel)
	if cmd == nil || initInvokedDir != dir {
		t.Fatalf("expected ExecProcess cmd for init wizard, cmd=%v dir=%q", cmd, initInvokedDir)
	}
	next, _ = m.Update(tuiExecDoneMsg{label: "init wizard", err: nil})
	m = next.(tuiModel)

	// Move down with 'j' to Kharej instance node02 -> press 't' -> shows pairing token modal.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m = next.(tuiModel)
	if sel, ok := m.currentInstance(); !ok || sel.Instance != "node02" {
		t.Fatalf("expected cursor on node02 after j, got %+v", sel)
	}
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	m = runTUICmd(t, next.(tuiModel), cmd)
	if m.mode != viewToken || !strings.HasPrefix(m.tokenValue, pairing.TokenPrefix) {
		t.Fatalf("expected viewToken with paqet-ir:// prefix, got mode=%v val=%q", m.mode, m.tokenValue)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(tuiModel)

	// Press '?' -> help modal -> esc back.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	m = next.(tuiModel)
	if m.mode != viewHelp || !strings.Contains(m.View(), "PAQET-IR KEYBINDINGS") {
		t.Fatalf("expected help modal")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(tuiModel)

	// Press 'x' -> typed-slug confirm remove on node02:
	// First submit wrong slug -> must reject without deleting!
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	m = next.(tuiModel)
	if m.mode != viewConfirmRemove || m.removeTarget != "node02" {
		t.Fatalf("expected viewConfirmRemove for node02, got mode=%v target=%q", m.mode, m.removeTarget)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("wrong")})
	m = next.(tuiModel)
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(tuiModel)
	if !m.removeMismatch || cmd != nil || m.mode != viewConfirmRemove {
		t.Fatalf("expected mismatch rejection without removal")
	}
	// Clear with Ctrl+U, type exact slug "node02", press Enter -> removes cleanly!
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	m = next.(tuiModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("node02")})
	m = next.(tuiModel)
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = runTUICmd(t, next.(tuiModel), cmd)
	if m.mode != viewMain || m.toast == nil || !strings.Contains(m.toast.text, "Removed node02 cleanly") {
		t.Fatalf("expected removal toast, got mode=%v toast=%+v", m.mode, m.toast)
	}
	if _, err := os.Stat(filepath.Join(dir, "node02.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected node02.yaml deleted, stat err=%v", err)
	}
	if len(fw.removed) != 1 || fw.removed[0] != "node02" {
		t.Fatalf("expected firewall removed for node02, got %v", fw.removed)
	}
}

func TestTUIModel_BattleTelemetryFullV3And80ColSafe(t *testing.T) {
	dir := t.TempDir()
	statusAddr := startFakeStatusServer(t,
		status.Snapshot{
			Instance:             "eu01",
			Role:                 irconfig.RoleIran,
			Engine:               irconfig.EngineV2,
			Profile:              irconfig.ProfileBalanced,
			ActiveStealthMode:    irconfig.StealthModeTLS13Real,
			ActiveDesyncStrategy: irconfig.DesyncStrategySplitDisorder,
			FirewallBackend:      "ebpf_tcx",
			Cipher:               irconfig.CipherAES128GCM,
			MTU:                  1320,
			ActiveFamily:         "ipv6",
			FailoverState:        "preferred_active",
			RSTCanaryOK:          true,
			RSTLeaks:             0,
			ActiveStreams:        14,
			TotalRotations:       2,
			WireOverheadRatio:    1.12,
			UDPBypassPackets:     325,
			BtlBwMbps:            92.4,
			SRTTMs:               42.6,
			LossRate:             0.012,
			FECRatio:             0.10,
			RetransmitRate:       0.004,
			ActivePaths:          2,
			PathStats: []status.PathStatus{
				{
					PathID:    0,
					Family:    "ipv6",
					SRTTMs:    39.1,
					LossRate:  0.005,
					BtlBwMbps: 61.2,
					Degraded:  false,
				},
				{
					PathID:    1,
					Family:    "ipv4",
					SRTTMs:    58.4,
					LossRate:  0.045,
					BtlBwMbps: 31.2,
					Degraded:  true,
				},
			},
			Sessions: []status.SessionStatus{
				{
					ID:            "sess-v3",
					Engine:        irconfig.EngineV2,
					Family:        "ipv6",
					StealthMode:   irconfig.StealthModeTLS13Real,
					LocalAddr:     "[2001:db8:1::1]:42000",
					RemoteAddr:    "[2001:db8:2::20]:9443",
					AgeSec:        600,
					ActiveStreams: 14,
					RTTMs:         42,
					BytesTx:       1024 * 1024,
					BytesRx:       2048 * 1024,
				},
			},
		},
		status.HealthResponse{OK: true, RSTCanaryOK: true},
		http.StatusOK,
	)

	if err := WriteConfigAtomic(filepath.Join(dir, "eu01.yaml"), makeIranConfig("eu01", statusAddr, true)); err != nil {
		t.Fatalf("seed eu01: %v", err)
	}

	sd := newFakeSystemd(true)
	sd.states[UnitName("eu01")] = "active"
	mgr := New(Options{ConfigDir: dir, Systemd: sd})

	renderer := lipgloss.NewRenderer(&bytes.Buffer{})
	renderer.SetColorProfile(termenv.Ascii)
	m := newTUIModel(context.Background(), mgr, renderer, true)
	m.width = 80
	m.height = 40
	m = runTUICmd(t, m, m.fetchListCmd())

	inspector := m.renderInspector(80)
	for _, want := range []string{
		"BATTLE TELEMETRY",
		"Engine: v2",
		"Guard: ebpf_tcx",
		"Desync: split_disorder",
		"Cipher: aes128gcm",
		"MTU: 1320",
		"BtlBw: 92.4Mbps",
		"SRTT: 42.6ms",
		"Loss: 1.2%",
		"FEC: 10.0%",
		"Retx: 0.4%",
		"Overhead: 1.12x",
		"UDP Bypass: 325",
		"PATH", "FAMILY", "STATE",
		"#0", "ipv6", "39.1ms", "0.5%", "61.2Mbps", "OK",
		"#1", "ipv4", "58.4ms", "4.5%", "31.2Mbps", "DEGRADED",
	} {
		if !strings.Contains(inspector, want) {
			t.Errorf("80-col inspector missing %q:\n%s", want, inspector)
		}
	}

	// Verify strict 80-column safety (zero horizontal overflow).
	for i, line := range strings.Split(inspector, "\n") {
		if w := lipgloss.Width(line); w > 80 {
			t.Errorf("inspector line %d overflowed 80 cols (width=%d): %q", i+1, w, line)
		}
	}
}

func TestTUIModel_BattleTelemetryLegacyAndEmptySnapshot(t *testing.T) {
	// Simulate an older v1.2 daemon returning minimal JSON without v3.0 telemetry fields.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/status" {
			_, _ = w.Write([]byte(`{"instance":"legacy01","role":"iran","profile":"balanced","active_stealth_mode":"tls13_real","active_family":"ipv4","failover_state":"preferred","rst_canary_ok":true,"rst_leaks":0,"active_streams":0,"sessions":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"rst_canary_ok":true}`))
	}))
	t.Cleanup(srv.Close)

	statusAddr := strings.TrimPrefix(srv.URL, "http://")
	client := NewStatusClient()
	snap, err := client.FetchStatus(context.Background(), statusAddr)
	if err != nil {
		t.Fatalf("FetchStatus legacy payload failed: %v", err)
	}
	if snap.Instance != "legacy01" || len(snap.PathStats) != 0 || snap.FirewallBackend != "" {
		t.Fatalf("unexpected decoded legacy snapshot: %+v", snap)
	}

	dir := t.TempDir()
	if err := WriteConfigAtomic(filepath.Join(dir, "legacy01.yaml"), makeIranConfig("legacy01", statusAddr, false)); err != nil {
		t.Fatalf("seed legacy01: %v", err)
	}
	sd := newFakeSystemd(true)
	sd.states[UnitName("legacy01")] = "active"
	mgr := New(Options{ConfigDir: dir, Systemd: sd})

	renderer := lipgloss.NewRenderer(&bytes.Buffer{})
	renderer.SetColorProfile(termenv.Ascii)
	m := newTUIModel(context.Background(), mgr, renderer, true)
	m.width = 80
	m.height = 36
	m = runTUICmd(t, m, m.fetchListCmd())

	inspector := m.renderInspector(80)
	for _, want := range []string{
		"BATTLE TELEMETRY",
		"Guard: -",
		"BtlBw: -",
		"SRTT: -",
		"Loss: 0.0%",
		"FEC: 0.0%",
		"Overhead: -",
		"UDP Bypass: 0",
	} {
		if !strings.Contains(inspector, want) {
			t.Errorf("legacy inspector missing %q:\n%s", want, inspector)
		}
	}
	// Multi-path table must NOT render when path_stats is empty.
	if strings.Contains(inspector, "PATH   FAMILY") || strings.Contains(inspector, "DEGRADED") {
		t.Errorf("legacy inspector unexpectedly rendered multi-path table:\n%s", inspector)
	}
	for i, line := range strings.Split(inspector, "\n") {
		if w := lipgloss.Width(line); w > 80 {
			t.Errorf("legacy inspector line %d overflowed 80 cols (width=%d): %q", i+1, w, line)
		}
	}
}
