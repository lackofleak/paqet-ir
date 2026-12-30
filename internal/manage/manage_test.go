package manage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/pairing"
	"paqet/internal/status"
)

type fakeSystemd struct {
	mu              sync.Mutex
	available       bool
	states          map[string]string
	units           []string
	actions         []string
	logsOutput      string
	restartErr      error
	disableErr      error
	listUnitsErr    error
	daemonReloadErr error
	resetFailedErr  error
}

func newFakeSystemd(available bool) *fakeSystemd {
	return &fakeSystemd{
		available: available,
		states:    make(map[string]string),
	}
}

func (f *fakeSystemd) IsAvailable() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.available
}

func (f *fakeSystemd) State(_ context.Context, unit string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.available {
		return "n/a"
	}
	if s, ok := f.states[unit]; ok {
		return s
	}
	return "inactive"
}

func (f *fakeSystemd) Start(_ context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "start:"+unit)
	f.states[unit] = "active"
	return nil
}

func (f *fakeSystemd) Stop(_ context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "stop:"+unit)
	f.states[unit] = "inactive"
	return nil
}

func (f *fakeSystemd) Restart(_ context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "restart:"+unit)
	if f.restartErr != nil {
		return f.restartErr
	}
	f.states[unit] = "active"
	return nil
}

func (f *fakeSystemd) DisableAndStop(_ context.Context, unit string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "disable-stop:"+unit)
	if f.disableErr != nil {
		return f.disableErr
	}
	f.states[unit] = "inactive"
	return nil
}

func (f *fakeSystemd) Logs(_ context.Context, unit string, lines int, follow bool, out, _ io.Writer) error {
	f.mu.Lock()
	f.actions = append(f.actions, fmt.Sprintf("logs:%s:%d:%v", unit, lines, follow))
	text := f.logsOutput
	f.mu.Unlock()
	if out != nil && text != "" {
		_, _ = io.WriteString(out, text)
	}
	return nil
}

func (f *fakeSystemd) ListUnits(_ context.Context, pattern string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "list-units:"+pattern)
	if f.listUnitsErr != nil {
		return nil, f.listUnitsErr
	}
	if !f.available {
		return nil, nil
	}
	out := make([]string, len(f.units))
	copy(out, f.units)
	return out, nil
}

func (f *fakeSystemd) DaemonReload(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "daemon-reload")
	return f.daemonReloadErr
}

func (f *fakeSystemd) ResetFailed(_ context.Context, pattern string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, "reset-failed:"+pattern)
	if f.resetFailedErr != nil {
		if isBenignSystemdNotFound(f.resetFailedErr) {
			return nil
		}
		return f.resetFailedErr
	}
	return nil
}

type fakeFirewallRemover struct {
	removed []string
	err     error
}

func (f *fakeFirewallRemover) Remove(_ context.Context, cfg *irconfig.Config) error {
	if f.err != nil {
		return f.err
	}
	f.removed = append(f.removed, cfg.Instance)
	return nil
}

type fakeIPDiscoverer struct {
	v4  string
	v6  string
	err error
}

func (f fakeIPDiscoverer) DiscoverLocalIPs(_ context.Context, _ *irconfig.Config) (string, string, error) {
	return f.v4, f.v6, f.err
}

func startFakeStatusServer(t *testing.T, snap status.Snapshot, health status.HealthResponse, healthCode int) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(healthCode)
		_ = json.NewEncoder(w).Encode(health)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func makeIranConfig(instance, statusListen string, withV6 bool) *irconfig.Config {
	mode := irconfig.ModeIPv4
	peerV6 := ""
	preferV6 := false
	if withV6 {
		mode = irconfig.ModeDual
		peerV6 = "2001:db8:200::20"
		preferV6 = true
	}
	return &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: instance,
		Network: irconfig.NetworkConfig{
			Mode:       mode,
			PreferIPv6: irconfig.BoolPtr(preferV6),
			PeerIPv4:   "203.0.113.20",
			PeerIPv6:   peerV6,
			TunnelPort: 9443,
		},
		Stealth: irconfig.StealthConfig{
			SNI: "files.example.com",
			PSK: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileBalanced,
		},
		Forwards: []irconfig.ForwardConfig{
			{
				Name:     "vless",
				Protocol: irconfig.ProtoTCP,
				Listen:   "127.0.0.1:18001",
				Target:   "127.0.0.1:28001",
			},
		},
		Status: irconfig.StatusConfig{
			Enabled: statusListen != "",
			Listen:  statusListen,
		},
	}
}

func makeKharejConfig(instance, localV4, localV6 string) *irconfig.Config {
	return &irconfig.Config{
		Role:     irconfig.RoleKharej,
		Instance: instance,
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeDual,
			PreferIPv6: irconfig.BoolPtr(true),
			LocalIPv4:  localV4,
			LocalIPv6:  localV6,
			PeerIPv4:   "198.51.100.10",
			PeerIPv6:   "2001:db8:100::10",
			TunnelPort: 9443,
		},
		Stealth: irconfig.StealthConfig{
			SNI:      "files.example.com",
			PSK:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			CertFile: "/etc/ssl/example.crt",
			KeyFile:  "/etc/ssl/example.key",
		},
		Transport: irconfig.TransportConfig{
			Profile: irconfig.ProfileEco,
		},
		AllowedTargets: []string{"127.0.0.1:28001"},
		Status: irconfig.StatusConfig{
			Enabled: false,
		},
	}
}

func TestSwitchProfile_AtomicWriteRestartAndHealthVerify(t *testing.T) {
	dir := t.TempDir()
	statusAddr := startFakeStatusServer(t,
		status.Snapshot{
			Instance:     "eu01",
			Role:         irconfig.RoleIran,
			Profile:      irconfig.ProfileGaming,
			ActiveFamily: "ipv6",
			RSTCanaryOK:  true,
			RSTLeaks:     0,
		},
		status.HealthResponse{OK: true, RSTCanaryOK: true},
		http.StatusOK,
	)

	cfg := makeIranConfig("eu01", statusAddr, true)
	cfg.Transport.KCP.Interval = irconfig.IntPtr(25)
	path := filepath.Join(dir, "eu01.yaml")
	if err := WriteConfigAtomic(path, cfg); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	sd := newFakeSystemd(true)
	sd.states[UnitName("eu01")] = "active"

	mgr := New(Options{
		ConfigDir:     dir,
		Systemd:       sd,
		HealthTimeout: 2 * time.Second,
	})

	res, err := mgr.SwitchProfile(context.Background(), "eu01", "gaming")
	if err != nil {
		t.Fatalf("SwitchProfile failed: %v", err)
	}
	if res.OldValue != "balanced" || res.NewValue != "gaming" {
		t.Errorf("unexpected profile transition: %+v", res)
	}
	if !res.ClearedOverride {
		t.Errorf("expected previous KCP override to be cleared")
	}
	if !res.Restarted || !res.HealthVerified || res.RSTLeaks != 0 {
		t.Errorf("expected restart & healthy verification, got %+v", res)
	}

	reloaded, err := irconfig.Load(path)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if reloaded.Transport.Profile != irconfig.ProfileGaming {
		t.Errorf("expected profile=gaming on disk, got %q", reloaded.Transport.Profile)
	}
	if reloaded.Transport.KCP.Interval != nil {
		t.Errorf("expected KCP override cleared on disk, got %v", *reloaded.Transport.KCP.Interval)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("expected 0600 permissions, got %#o", perm)
	}
}

func TestSwitchProfile_SkipsRestartGracefullyWhenNotUnderSystemd(t *testing.T) {
	dir := t.TempDir()
	cfg := makeIranConfig("node01", "", true)
	path := filepath.Join(dir, "node01.yaml")
	if err := WriteConfigAtomic(path, cfg); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	mgr := New(Options{
		ConfigDir: dir,
		Systemd:   newFakeSystemd(false),
	})

	res, err := mgr.SwitchProfile(context.Background(), "node01", "rescue")
	if err != nil {
		t.Fatalf("SwitchProfile failed: %v", err)
	}
	if res.Restarted {
		t.Errorf("expected Restarted=false when systemd unavailable")
	}
	if !strings.Contains(res.Hint, "systemd is not active") {
		t.Errorf("expected helpful hint, got %q", res.Hint)
	}
}

func TestSwitchFamily_RejectsMissingPeerIPv6AndSwitchesCleanly(t *testing.T) {
	dir := t.TempDir()
	// IPv4-only config (peer_ipv6 is empty).
	v4Only := makeIranConfig("v4node", "", false)
	v4Path := filepath.Join(dir, "v4node.yaml")
	if err := WriteConfigAtomic(v4Path, v4Only); err != nil {
		t.Fatalf("seed v4node: %v", err)
	}

	mgr := New(Options{
		ConfigDir: dir,
		Systemd:   newFakeSystemd(false),
	})

	// Reject switching to ipv6 or dual-v6 when peer_ipv6 is empty.
	for _, target := range []string{"ipv6", "dual-v6", "dual-v4"} {
		if _, err := mgr.SwitchFamily(context.Background(), "v4node", target); err == nil {
			t.Errorf("expected SwitchFamily(%q) to fail when peer_ipv6 is empty", target)
		}
	}

	// Verify config remained untouched on disk.
	stillV4, err := irconfig.Load(v4Path)
	if err != nil {
		t.Fatalf("reload v4node: %v", err)
	}
	if stillV4.Network.Mode != irconfig.ModeIPv4 {
		t.Errorf("expected mode to stay ipv4, got %q", stillV4.Network.Mode)
	}

	// Dual-stack config switches cleanly between dual-v6, dual-v4, ipv6, ipv4.
	dualCfg := makeIranConfig("dualnode", "", true)
	dualPath := filepath.Join(dir, "dualnode.yaml")
	if err := WriteConfigAtomic(dualPath, dualCfg); err != nil {
		t.Fatalf("seed dualnode: %v", err)
	}

	res, err := mgr.SwitchFamily(context.Background(), "dualnode", "dual-v4")
	if err != nil {
		t.Fatalf("SwitchFamily dual-v4 failed: %v", err)
	}
	if res.OldValue != "dual-v6" || res.NewValue != "dual-v4" {
		t.Errorf("unexpected family transition: %+v", res)
	}
	loaded, err := irconfig.Load(dualPath)
	if err != nil {
		t.Fatalf("reload dualnode: %v", err)
	}
	if loaded.Network.Mode != irconfig.ModeDual || loaded.Network.PreferIPv6Enabled() {
		t.Errorf("expected dual with prefer_ipv6=false, got mode=%q prefer_ipv6=%v", loaded.Network.Mode, loaded.Network.PreferIPv6Enabled())
	}

	if _, err := mgr.SwitchFamily(context.Background(), "dualnode", "ipv6"); err != nil {
		t.Fatalf("SwitchFamily ipv6 failed: %v", err)
	}
	loaded, err = irconfig.Load(dualPath)
	if err != nil {
		t.Fatalf("reload dualnode after ipv6: %v", err)
	}
	if loaded.Network.Mode != irconfig.ModeIPv6 {
		t.Errorf("expected mode=ipv6, got %q", loaded.Network.Mode)
	}
}

func TestExportToken_KharejAutoDiscoverAndRejectIran(t *testing.T) {
	dir := t.TempDir()
	khCfg := makeKharejConfig("node02", "auto", "auto")
	if err := WriteConfigAtomic(filepath.Join(dir, "node02.yaml"), khCfg); err != nil {
		t.Fatalf("seed node02: %v", err)
	}
	irCfg := makeIranConfig("relay01", "", true)
	if err := WriteConfigAtomic(filepath.Join(dir, "relay01.yaml"), irCfg); err != nil {
		t.Fatalf("seed relay01: %v", err)
	}

	mgr := New(Options{
		ConfigDir: dir,
		Discoverer: fakeIPDiscoverer{
			v4: "203.0.113.40",
			v6: "2001:db8:400::40",
		},
	})

	rawTok, err := mgr.ExportToken(context.Background(), "node02", "", "")
	if err != nil {
		t.Fatalf("ExportToken(node02) failed: %v", err)
	}
	if !strings.HasPrefix(rawTok, pairing.TokenPrefix) {
		t.Fatalf("expected token prefix %q, got %q", pairing.TokenPrefix, rawTok)
	}
	decoded, err := pairing.Decode(rawTok)
	if err != nil {
		t.Fatalf("decode exported token: %v", err)
	}
	if decoded.Instance != "node02" || decoded.PeerIPv4 != "203.0.113.40" || decoded.PeerIPv6 != "2001:db8:400::40" || decoded.Profile != irconfig.ProfileEco {
		t.Errorf("unexpected decoded token: %+v", decoded)
	}

	// Iran instances must be rejected.
	if _, err := mgr.ExportToken(context.Background(), "relay01", "", ""); err == nil {
		t.Errorf("expected ExportToken to reject iran instance")
	}
}

func TestListAndFormatTable(t *testing.T) {
	dir := t.TempDir()
	statusAddr := startFakeStatusServer(t,
		status.Snapshot{
			Instance:          "eu01",
			Role:              irconfig.RoleIran,
			Profile:           irconfig.ProfileEco,
			ActiveStealthMode: irconfig.StealthModeStatelessPSK,
			ActiveFamily:      "ipv6",
			RSTCanaryOK:       true,
			RSTLeaks:          0,
			Sessions: []status.SessionStatus{
				{ID: "s1", Family: "ipv6", ActiveStreams: 3},
				{ID: "s2", Family: "ipv6", ActiveStreams: 1},
			},
		},
		status.HealthResponse{OK: true, RSTCanaryOK: true},
		http.StatusOK,
	)

	cfg1 := makeIranConfig("eu01", statusAddr, true)
	cfg1.Transport.Profile = irconfig.ProfileEco
	cfg1.Stealth.Mode = irconfig.StealthModeAuto
	if err := WriteConfigAtomic(filepath.Join(dir, "eu01.yaml"), cfg1); err != nil {
		t.Fatalf("seed eu01: %v", err)
	}
	cfg2 := makeKharejConfig("node01", "203.0.113.50", "2001:db8:500::50")
	if err := WriteConfigAtomic(filepath.Join(dir, "node01.yaml"), cfg2); err != nil {
		t.Fatalf("seed node01: %v", err)
	}

	sd := newFakeSystemd(true)
	sd.states[UnitName("eu01")] = "active"
	sd.states[UnitName("node01")] = "inactive"

	mgr := New(Options{
		ConfigDir: dir,
		Systemd:   sd,
	})

	items, err := mgr.List(context.Background())
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 instances, got %d", len(items))
	}

	var buf bytes.Buffer
	FormatListTable(&buf, items)
	out := buf.String()

	for _, want := range []string{
		"INSTANCE", "ROLE", "PROFILE", "STEALTH", "MODE/PREFER", "TUNNEL_PORT", "BRIDGE", "SYSTEMD_STATE", "ACTIVE_FAMILY", "SESSIONS", "RST_LEAKS",
		"eu01", "iran", "eco", "auto(stateless_psk)", "dual-v6", "9443", "18001->28001", "active", "ipv6", "2", "0",
		"node01", "kharej", "tls13_real", "allow:28001", "inactive",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected table output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestInteractiveManageMenuNavigation(t *testing.T) {
	dir := t.TempDir()
	statusAddr := startFakeStatusServer(t,
		status.Snapshot{
			Instance:      "eu01",
			Role:          irconfig.RoleIran,
			Profile:       irconfig.ProfileBalanced,
			ActiveFamily:  "ipv6",
			FailoverState: "preferred_active",
			RSTCanaryOK:   true,
			RSTLeaks:      0,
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
	sd.states[UnitName("node02")] = "active"
	sd.logsOutput = "Dec 26 12:00:00 host paqet-ir: iran runtime active\n"
	fw := &fakeFirewallRemover{}

	var (
		doctorRan bool
		wizardRan bool
	)

	// Scripted menu walk:
	// 1 -> list & inspect "eu01"
	// 3 -> switch profile of "1" (eu01) -> "1" (eco)
	// 4 -> switch family of "eu01" -> "2" (dual-v4)
	// 5 -> service control "1" (eu01) -> "3" (restart)
	// 6 -> doctor on "1" (eu01) -> "n" (preflight)
	// 7 -> show Kharej token -> "1" (node02)
	// 8 -> logs on "1" (eu01) -> "25" lines -> "n" follow
	// 2 -> init wizard
	// 9 -> remove "2" (node02) -> confirm "node02"
	// 0 -> exit
	scriptedInput := strings.Join([]string{
		"1", "eu01",
		"3", "1", "1",
		"4", "eu01", "2",
		"5", "1", "3",
		"6", "1", "n",
		"7", "1",
		"8", "1", "25", "n",
		"2",
		"9", "2", "node02",
		"0",
	}, "\n") + "\n"

	var outBuf bytes.Buffer
	mgr := New(Options{
		ConfigDir:     dir,
		Systemd:       sd,
		Firewall:      fw,
		HealthTimeout: 2 * time.Second,
		In:            strings.NewReader(scriptedInput),
		Out:           &outBuf,
		ErrOut:        &outBuf,
		WizardRunner: func(_ context.Context, _ string, _ io.Reader, w io.Writer) error {
			wizardRan = true
			fmt.Fprintln(w, "wizard mocked ok")
			return nil
		},
		DoctorRunner: func(_ context.Context, cfg *irconfig.Config, live bool, w io.Writer) error {
			doctorRan = true
			fmt.Fprintf(w, "doctor mocked ok for %s (live=%v)\n", cfg.Instance, live)
			return nil
		},
	})

	if err := mgr.RunMenu(context.Background()); err != nil {
		t.Fatalf("RunMenu returned unexpected error: %v", err)
	}

	out := outBuf.String()
	for _, want := range []string{
		"paqet-ir Management Console",
		"eu01",
		"Updated \"eu01\" profile: balanced -> eco",
		"Updated \"eu01\" IP family: dual-v6 -> dual-v4",
		"Executed restart on paqet-ir@eu01.service",
		"doctor mocked ok for eu01 (live=false)",
		pairing.TokenPrefix,
		"iran runtime active",
		"wizard mocked ok",
		"Removed instance \"node02\" cleanly",
		"Goodbye.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected menu output to contain %q, got:\n%s", want, out)
		}
	}

	if !doctorRan || !wizardRan {
		t.Errorf("expected wizardRan=%v doctorRan=%v to both be true", wizardRan, doctorRan)
	}
	if len(fw.removed) != 1 || fw.removed[0] != "node02" {
		t.Errorf("expected firewall.Remove for node02, got %v", fw.removed)
	}
	if _, err := os.Stat(filepath.Join(dir, "node02.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected node02.yaml to be deleted, stat err=%v", err)
	}

	euCfg, err := irconfig.Load(filepath.Join(dir, "eu01.yaml"))
	if err != nil {
		t.Fatalf("load updated eu01: %v", err)
	}
	if euCfg.Transport.Profile != irconfig.ProfileEco {
		t.Errorf("expected eu01 profile=eco, got %q", euCfg.Transport.Profile)
	}
	if euCfg.Network.Mode != irconfig.ModeDual || euCfg.Network.PreferIPv6Enabled() {
		t.Errorf("expected eu01 dual-v4, got mode=%q prefer_ipv6=%v", euCfg.Network.Mode, euCfg.Network.PreferIPv6Enabled())
	}
}

func TestSwitchStealthMode_AtomicRestartHealthAndMenu(t *testing.T) {
	dir := t.TempDir()
	statusAddr := startFakeStatusServer(t,
		status.Snapshot{
			Instance:          "eu01",
			Role:              irconfig.RoleIran,
			Profile:           irconfig.ProfileBalanced,
			ActiveStealthMode: irconfig.StealthModeStatelessPSK,
			ActiveFamily:      "ipv6",
			FailoverState:     "preferred_active",
			RSTCanaryOK:       true,
			RSTLeaks:          0,
		},
		status.HealthResponse{OK: true, RSTCanaryOK: true},
		http.StatusOK,
	)

	path := filepath.Join(dir, "eu01.yaml")
	if err := WriteConfigAtomic(path, makeIranConfig("eu01", statusAddr, true)); err != nil {
		t.Fatalf("seed eu01: %v", err)
	}

	sd := newFakeSystemd(true)
	sd.states[UnitName("eu01")] = "active"

	mgr := New(Options{
		ConfigDir:     dir,
		Systemd:       sd,
		HealthTimeout: 2 * time.Second,
	})

	// Reject invalid stealth mode.
	if _, err := mgr.SwitchStealthMode(context.Background(), "eu01", "bogus"); err == nil {
		t.Fatal("expected SwitchStealthMode to reject invalid mode")
	}

	// Switch tls13_real -> auto.
	res, err := mgr.SwitchStealthMode(context.Background(), "eu01", "auto")
	if err != nil {
		t.Fatalf("SwitchStealthMode(auto) failed: %v", err)
	}
	if res.OldValue != "tls13_real" || res.NewValue != "auto" || !res.Restarted || !res.HealthVerified || res.RSTLeaks != 0 {
		t.Fatalf("unexpected SwitchStealthMode result: %+v", res)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %#o", info.Mode().Perm())
	}

	// Verify GetStatus & FormatStatusText surface active_stealth_mode.
	ds, err := mgr.GetStatus(context.Background(), "eu01")
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	if ds.StealthMode != "auto" || ds.Snapshot == nil || ds.Snapshot.ActiveStealthMode != "stateless_psk" {
		t.Fatalf("unexpected status stealth fields: mode=%q snap=%+v", ds.StealthMode, ds.Snapshot)
	}
	var statusBuf bytes.Buffer
	FormatStatusText(&statusBuf, ds)
	if !strings.Contains(statusBuf.String(), "Active Stealth: stateless_psk") || !strings.Contains(statusBuf.String(), "Stealth: auto") {
		t.Fatalf("status text missing properly spaced stealth info:\n%s", statusBuf.String())
	}

	// Verify interactive menu option 10 switches stealth mode to stateless_psk.
	var menuOut bytes.Buffer
	menuMgr := New(Options{
		ConfigDir:     dir,
		Systemd:       sd,
		HealthTimeout: 2 * time.Second,
		In:            strings.NewReader("10\n1\n2\n0\n"),
		Out:           &menuOut,
		ErrOut:        &menuOut,
	})
	if err := menuMgr.RunMenu(context.Background()); err != nil {
		t.Fatalf("RunMenu failed: %v", err)
	}
	if !strings.Contains(menuOut.String(), `Updated "eu01" stealth mode: auto -> stateless_psk`) {
		t.Fatalf("expected menu stealth switch output, got:\n%s", menuOut.String())
	}
	reloaded, err := irconfig.Load(path)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if reloaded.Stealth.Mode != irconfig.StealthModeStatelessPSK {
		t.Fatalf("expected stealth.mode=stateless_psk on disk, got %q", reloaded.Stealth.Mode)
	}
}

func TestFormatHelpersAndStatusSessionsFormatting(t *testing.T) {
	if got := FormatBytes(512); got != "512 B" {
		t.Fatalf("FormatBytes(512)=%q want 512 B", got)
	}
	if got := FormatBytes(2048); got != "2.0 KiB" {
		t.Fatalf("FormatBytes(2048)=%q want 2.0 KiB", got)
	}
	if got := FormatBytes(5 * 1024 * 1024); got != "5.0 MiB" {
		t.Fatalf("FormatBytes(5MiB)=%q want 5.0 MiB", got)
	}
	if got := FormatBytes(3 * 1024 * 1024 * 1024); got != "3.00 GiB" {
		t.Fatalf("FormatBytes(3GiB)=%q want 3.00 GiB", got)
	}

	if got := FormatAge(4*3600 + 12*60); got != "4h 12m" {
		t.Fatalf("FormatAge(4h12m)=%q want 4h 12m", got)
	}
	if got := FormatAge(95); got != "1m 35s" {
		t.Fatalf("FormatAge(95)=%q want 1m 35s", got)
	}
	if got := FormatAge(42); got != "42s" {
		t.Fatalf("FormatAge(42)=%q want 42s", got)
	}

	ds := &DetailedStatus{
		Instance:     "eu01",
		ConfigPath:   "/etc/paqet-ir/eu01.yaml",
		Role:         irconfig.RoleIran,
		Profile:      irconfig.ProfileBalanced,
		StealthMode:  irconfig.StealthModeAuto,
		ModePrefer:   FamilyDualV6,
		TunnelPort:   9443,
		SystemdUnit:  UnitName("eu01"),
		SystemdState: "active",
		Online:       true,
		Health:       &status.HealthResponse{OK: true, RSTCanaryOK: true},
		Snapshot: &status.Snapshot{
			ActiveStealthMode: irconfig.StealthModeTLS13Real,
			ActiveFamily:      "ipv6",
			FailoverState:     "preferred_active",
			RSTCanaryOK:       true,
			Sessions: []status.SessionStatus{
				{
					ID:            "sess-1",
					Family:        "ipv6",
					LocalAddr:     "[2001:db8::1]:40000",
					RemoteAddr:    "[2001:db8::2]:9443",
					AgeSec:        float64(4*3600 + 12*60),
					ActiveStreams: 4,
					RTTMs:         35,
					BytesTx:       3 * 1024 * 1024,
					BytesRx:       2 * 1024 * 1024 * 1024,
				},
			},
		},
	}
	var buf bytes.Buffer
	FormatStatusText(&buf, ds)
	out := buf.String()
	for _, want := range []string{"Active Stealth: tls13_real", "4h 12m", "3.0 MiB", "2.00 GiB", "35ms"} {
		if !strings.Contains(out, want) {
			t.Errorf("FormatStatusText missing %q:\n%s", want, out)
		}
	}
}
