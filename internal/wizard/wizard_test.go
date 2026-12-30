//go:build linux

package wizard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
	"paqet/internal/pairing"
)

type mockProber struct {
	snap          netdisc.LinkSnapshot
	snapErr       error
	occupied      []OccupiedPort
	occupiedErr   error
	certs         []DiscoveredCert
	certsErr      error
	readableFiles map[string]bool
}

func (m *mockProber) DiscoverNetwork(context.Context) (netdisc.LinkSnapshot, error) {
	return m.snap, m.snapErr
}

func (m *mockProber) ScanOccupiedPorts(context.Context) ([]OccupiedPort, error) {
	return m.occupied, m.occupiedErr
}

func (m *mockProber) DiscoverCaddyCerts(context.Context) ([]DiscoveredCert, error) {
	return m.certs, m.certsErr
}

func (m *mockProber) FileReadable(path string) error {
	if m.readableFiles != nil && m.readableFiles[path] {
		return nil
	}
	return errors.New("file not found or unreadable")
}

type mockServiceStarter struct {
	canStart     bool
	state        string
	err          error
	startedInsts []string
}

func (m *mockServiceStarter) CanStart() bool {
	return m.canStart
}

func (m *mockServiceStarter) EnableAndStart(_ context.Context, instance string) (string, error) {
	m.startedInsts = append(m.startedInsts, instance)
	state := m.state
	if state == "" {
		state = "active"
	}
	return state, m.err
}

func extractPairingToken(output string) string {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, pairing.TokenPrefix) {
			return trimmed
		}
	}
	return ""
}

func TestKharejToIranEndToEndWizardFlow(t *testing.T) {
	ctx := context.Background()

	// 1. Simulate Kharej exit host: single NIC eth0, /64 IPv6, ACME certs, occupied ports.
	kharejCert := "/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/edge.example.net/edge.example.net.crt"
	kharejKey := "/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/edge.example.net/edge.example.net.key"
	kharejProber := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName:  "eth0",
			InterfaceIndex: 2,
			LocalMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
			IPv4: &netdisc.FamilyInfo{
				InterfaceName:  "eth0",
				InterfaceIndex: 2,
				MTU:            1500,
				LocalIP:        netip.MustParseAddr("198.51.100.20"),
				PrefixLen:      24,
				GatewayIP:      netip.MustParseAddr("198.51.100.1"),
				GatewayMAC:     net.HardwareAddr{0x00, 0x1c, 0x73, 0x54, 0xb4, 0xf7},
			},
			IPv6: &netdisc.FamilyInfo{
				InterfaceName:  "eth0",
				InterfaceIndex: 2,
				MTU:            1500,
				LocalIP:        netip.MustParseAddr("2001:db8:3:3::20"),
				PrefixLen:      64,
				GatewayIP:      netip.MustParseAddr("fe80::1"),
				GatewayMAC:     net.HardwareAddr{0x00, 0x1c, 0x73, 0x54, 0xb4, 0xf7},
			},
		},
		occupied: []OccupiedPort{
			{Protocol: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 80},
			{Protocol: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 443},
			{Protocol: "tcp", Addr: netip.MustParseAddr("::"), Port: 8080},
			{Protocol: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 2019},
			{Protocol: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 11111},
		},
		certs: []DiscoveredCert{
			{
				Domain:   "edge.example.net",
				CertPath: kharejCert,
				KeyPath:  kharejKey,
				Source:   "caddy",
			},
			{
				Domain:   "media.example.net",
				CertPath: "/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/media.example.net/media.example.net.crt",
				KeyPath:  "/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/media.example.net/media.example.net.key",
				Source:   "caddy",
			},
		},
		readableFiles: map[string]bool{
			kharejCert: true,
			kharejKey:  true,
		},
	}

	kharejDir := filepath.Join(t.TempDir(), "kharej-etc")
	kharejInput := strings.Join([]string{
		"kharej",          // role (canonical string)
		"edge-eu",         // instance slug
		"",                // network mode (default: dual from auto-detect)
		"",                // prefer_ipv6 (default: Y)
		"443",             // occupied TCP port -> must be rejected!
		"8080",            // occupied IPv6 wildcard TCP port -> must be rejected!
		"9443",            // free TCP port -> accepted
		"",                // stealth mode (default: auto)
		"1",               // select discovered Caddy cert #1 (edge.example.net)
		"127.0.0.1:443",   // optional fallback_addr
		"127.0.0.1:28001", // allowed_targets
		"throughput",      // profile (canonical string)
		"203.0.113.10",    // Iran peer IPv4
		"2001:db8:1:3::1", // Iran peer IPv6
		"y",               // enable status endpoint
		"127.0.0.1:2019",  // occupied loopback TCP port -> must be rejected!
		"127.0.0.1:19101", // free loopback status port -> accepted
		"n",               // Guided defaults (skip advanced v2)
	}, "\n") + "\n"

	var kharejOut bytes.Buffer
	kharejRes, err := Run(ctx, Options{
		ConfigDir:      kharejDir,
		In:             strings.NewReader(kharejInput),
		Out:            &kharejOut,
		Prober:         kharejProber,
		ServiceStarter: &mockServiceStarter{canStart: false},
	})
	if err != nil {
		t.Fatalf("Kharej Run failed: %v\nOutput:\n%s", err, kharejOut.String())
	}

	// Verify occupied port collisions were reported.
	kharejOutStr := kharejOut.String()
	if !strings.Contains(kharejOutStr, "port 443/tcp is already in use") {
		t.Fatalf("expected 443 collision message in output:\n%s", kharejOutStr)
	}
	if !strings.Contains(kharejOutStr, "port 8080/tcp is already in use") {
		t.Fatalf("expected 8080 collision message in output:\n%s", kharejOutStr)
	}
	if !strings.Contains(kharejOutStr, "127.0.0.1:2019 conflicts with an occupied port") {
		t.Fatalf("expected status 2019 collision message in output:\n%s", kharejOutStr)
	}

	// Verify directory permissions (0700) and config file permissions (0600).
	dirInfo, err := os.Stat(kharejDir)
	if err != nil {
		t.Fatalf("stat kharejDir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected ConfigDir mode 0700, got %o", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(kharejRes.ConfigPath)
	if err != nil {
		t.Fatalf("stat kharej config: %v", err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected config file mode 0600, got %o", fileInfo.Mode().Perm())
	}

	// Reload Kharej config cleanly via irconfig.Load() and verify Guided v2 defaults.
	loadedKharej, err := irconfig.Load(kharejRes.ConfigPath)
	if err != nil {
		t.Fatalf("irconfig.Load(kharej) failed: %v", err)
	}
	if err := loadedKharej.Validate(); err != nil {
		t.Fatalf("loadedKharej.Validate() failed: %v", err)
	}
	if loadedKharej.Network.TunnelPort != 9443 ||
		loadedKharej.Stealth.Mode != irconfig.StealthModeAuto ||
		loadedKharej.Stealth.Cipher != irconfig.CipherAuto ||
		loadedKharej.Stealth.SNI != "edge.example.net" ||
		loadedKharej.Stealth.CertFile != kharejCert ||
		loadedKharej.Stealth.KeyFile != kharejKey ||
		loadedKharej.Transport.Engine != irconfig.EngineV2 ||
		loadedKharej.Transport.Profile != irconfig.ProfileThroughput ||
		loadedKharej.Firewall.Backend != irconfig.FirewallBackendAuto {
		t.Fatalf("unexpected Kharej loaded config: %+v", loadedKharej)
	}

	// Extract printed paqet-ir:// pairing token directly from Kharej stdout.
	printedToken := extractPairingToken(kharejOutStr)
	if printedToken == "" {
		t.Fatalf("expected printed paqet-ir:// pairing token in output:\n%s", kharejOutStr)
	}
	if printedToken != kharejRes.PairingToken {
		t.Fatalf("printed token != Result.PairingToken")
	}

	// 2. Simulate a single-host /128 VPS Iran relay: split-NIC ens192 (IPv4) + ens224 (IPv6 /128, RA MTU 8900).
	iranProber := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName:  "ens192",
			InterfaceIndex: 2,
			LocalMAC:       net.HardwareAddr{0x02, 0x50, 0x56, 0x00, 0x00, 0x01},
			IPv4: &netdisc.FamilyInfo{
				InterfaceName:  "ens192",
				InterfaceIndex: 2,
				MTU:            1500,
				LocalIP:        netip.MustParseAddr("203.0.113.10"),
				PrefixLen:      24,
				GatewayIP:      netip.MustParseAddr("203.0.113.1"),
				GatewayMAC:     net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01},
			},
			IPv6: &netdisc.FamilyInfo{
				InterfaceName:  "ens224",
				InterfaceIndex: 3,
				MTU:            1500,
				RouteMTU:       8900,
				LocalIP:        netip.MustParseAddr("2001:db8:1:3::1"),
				PrefixLen:      128, // single /128 -> SupportsIPv6Rotation() == false!
				GatewayIP:      netip.MustParseAddr("fe80::1:ff:fe00:1"),
				GatewayMAC:     net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01},
			},
		},
		occupied: []OccupiedPort{
			{Protocol: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 443},
			{Protocol: "udp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 443},
			{Protocol: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 2053},
			{Protocol: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 11111},
			{Protocol: "tcp", Addr: netip.MustParseAddr("::"), Port: 22222},
		},
	}

	iranDir := filepath.Join(t.TempDir(), "iran-etc")
	iranInput := strings.Join([]string{
		"iran",            // role
		printedToken,      // import pairing token extracted from Kharej stdout
		"",                // profile (keep token's "throughput")
		"vless-main",      // forward 1 name
		"tcp",             // forward 1 protocol
		"127.0.0.1:2053",  // occupied loopback TCP -> rejected!
		"127.0.0.1:443",   // occupied wildcard 0.0.0.0:443 TCP -> rejected!
		"127.0.0.1:22222", // occupied dual-stack [::]:22222 TCP -> rejected!
		"127.0.0.1:18001", // free TCP port -> accepted
		"127.0.0.1:28001", // Kharej target
		"y",               // add another forward
		"dns-udp",         // forward 2 name
		"udp",             // forward 2 protocol
		"127.0.0.1:443",   // occupied wildcard UDP 443 -> rejected!
		"127.0.0.1:18001", // same port as TCP forward, different protocol (UDP) -> allowed!
		"127.0.0.1:28002", // Kharej UDP target
		"n",               // no more forwards
		"y",               // enable status endpoint
		"127.0.0.1:18001", // collides with configured TCP forward -> rejected!
		"127.0.0.1:11111", // collides with occupied xray port -> rejected!
		"127.0.0.1:19101", // free loopback status port -> accepted
		"y",               // open advanced v2 options to customize pool sessions/rotations
		"none",            // desync strategy
		"off",             // multipath mode
		"3",               // pool sessions
		"15m",             // rotate_min_duration
		"35m",             // rotate_max_duration
		"",                // firewall backend (default auto)
		"",                // engine (default v2)
		"",                // cipher (default auto)
	}, "\n") + "\n"

	var iranOut bytes.Buffer
	iranRes, err := Run(ctx, Options{
		ConfigDir:      iranDir,
		In:             strings.NewReader(iranInput),
		Out:            &iranOut,
		Prober:         iranProber,
		ServiceStarter: &mockServiceStarter{canStart: false},
	})
	if err != nil {
		t.Fatalf("Iran Run failed: %v\nOutput:\n%s", err, iranOut.String())
	}

	iranOutStr := iranOut.String()
	// Verify split-NIC detection, /128 IPv6 rotation skip, and Iran forward flow diagram.
	if !strings.Contains(iranOutStr, "Split-NIC detected: IPv4 on ens192, IPv6 on ens224") {
		t.Fatalf("expected split-NIC notice in output:\n%s", iranOutStr)
	}
	if !strings.Contains(iranOutStr, "IPv6 source rotation disabled: detected local IPv6 is /128") {
		t.Fatalf("expected /128 rotation skip notice in output:\n%s", iranOutStr)
	}
	if !strings.Contains(iranOutStr, "127.0.0.1:2053 (tcp) conflicts with an occupied port") {
		t.Fatalf("expected 2053 collision notice in output:\n%s", iranOutStr)
	}
	if !strings.Contains(iranOutStr, iranForwardFlowHelp) {
		t.Fatalf("expected Iran forward flow explanation in output:\n%s", iranOutStr)
	}

	// Reload Iran config cleanly via irconfig.Load().
	loadedIran, err := irconfig.Load(iranRes.ConfigPath)
	if err != nil {
		t.Fatalf("irconfig.Load(iran) failed: %v", err)
	}
	if err := loadedIran.Validate(); err != nil {
		t.Fatalf("loadedIran.Validate() failed: %v", err)
	}

	// Assert Kharej and Iran configs pair cleanly.
	if loadedIran.Instance != loadedKharej.Instance ||
		loadedIran.Stealth.Mode != irconfig.StealthModeAuto ||
		loadedIran.Stealth.PSK != loadedKharej.Stealth.PSK ||
		loadedIran.Stealth.SNI != loadedKharej.Stealth.SNI ||
		loadedIran.Network.TunnelPort != loadedKharej.Network.TunnelPort ||
		loadedIran.Network.PeerIPv4 != "198.51.100.20" ||
		loadedIran.Network.PeerIPv6 != "2001:db8:3:3::20" ||
		loadedIran.Network.IPv6RotationCIDR != "" ||
		loadedIran.Pool.Sessions != 3 ||
		loadedIran.Pool.RotateMinDuration.Duration != 15*time.Minute ||
		loadedIran.Pool.RotateMaxDuration.Duration != 35*time.Minute ||
		len(loadedIran.Forwards) != 2 ||
		loadedIran.Forwards[0].Listen != "127.0.0.1:18001" ||
		loadedIran.Forwards[0].Protocol != irconfig.ProtoTCP ||
		loadedIran.Forwards[1].Listen != "127.0.0.1:18001" ||
		loadedIran.Forwards[1].Protocol != irconfig.ProtoUDP ||
		!loadedIran.Status.Enabled ||
		loadedIran.Status.Listen != "127.0.0.1:19101" {
		t.Fatalf("unexpected loaded Iran config: %+v", loadedIran)
	}

	// Extract and parse the printed 3x-ui outbound JSON snippet to ensure valid VLESS security:none JSON.
	jsonStart := strings.Index(iranOutStr, "{\n  \"tag\": \"paqet-ir-vless-main\"")
	if jsonStart < 0 {
		t.Fatalf("expected 3x-ui outbound JSON snippet in output:\n%s", iranOutStr)
	}
	var outbound xrayOutbound
	dec := json.NewDecoder(strings.NewReader(iranOutStr[jsonStart:]))
	if err := dec.Decode(&outbound); err != nil {
		t.Fatalf("failed to parse printed 3x-ui outbound JSON: %v", err)
	}
	if outbound.Protocol != "vless" ||
		outbound.StreamSettings.Security != "none" ||
		len(outbound.Settings.VNext) != 1 ||
		outbound.Settings.VNext[0].Address != "127.0.0.1" ||
		outbound.Settings.VNext[0].Port != 18001 {
		t.Fatalf("unexpected 3x-ui outbound JSON snippet: %+v", outbound)
	}
}

func TestNumberedSelectionBarePortsAndAdvancedV2Pairing(t *testing.T) {
	ctx := context.Background()

	// 1. Kharej configured exclusively via 1-based numbered selections + bare ports + Advanced v2.
	kharejProber := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("198.51.100.30"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("198.51.100.1"),
			},
			IPv6: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("2001:db8:20::30"),
				PrefixLen:     64,
				GatewayIP:     netip.MustParseAddr("fe80::1"),
			},
		},
		readableFiles: map[string]bool{
			"/etc/paqet-ir/certs/adv.crt": true,
			"/etc/paqet-ir/certs/adv.key": true,
		},
	}

	kharejInput := strings.Join([]string{
		"1",                           // role: 1 = kharej
		"adv-edge",                    // instance
		"1",                           // mode: 1 = dual
		"y",                           // prefer_ipv6
		"9443",                        // tunnel port
		"2",                           // stealth: 2 = tls13_real
		"adv.example.net",             // SNI
		"/etc/paqet-ir/certs/adv.crt", // cert
		"/etc/paqet-ir/certs/adv.key", // key
		"8443",                        // bare port fallback -> 127.0.0.1:8443
		"2053, [::1]:2054",            // bare port + IPv6 loopback allowed_targets
		"4",                           // profile: 4 = throughput
		"203.0.113.30",                // Iran peer IPv4
		"2001:db8:10::30",             // Iran peer IPv6
		"y",                           // enable status
		"19201",                       // bare port status -> 127.0.0.1:19201
		"y",                           // configure advanced v2
		"1",                           // engine: 1 = v2
		"3",                           // multipath: 3 = stripe
		"3",                           // cipher: 3 = chacha20poly1305
		"2",                           // firewall: 2 = ebpf
	}, "\n") + "\n"

	var kharejOut bytes.Buffer
	kharejRes, err := Run(ctx, Options{
		ConfigDir:      t.TempDir(),
		In:             strings.NewReader(kharejInput),
		Out:            &kharejOut,
		Prober:         kharejProber,
		ServiceStarter: &mockServiceStarter{canStart: false},
		Plain:          true,
	})
	if err != nil {
		t.Fatalf("Kharej advanced numbered Run failed: %v\nOutput:\n%s", err, kharejOut.String())
	}

	kCfg, err := irconfig.Load(kharejRes.ConfigPath)
	if err != nil {
		t.Fatalf("load kharej config: %v", err)
	}
	if kCfg.Stealth.FallbackAddr != "127.0.0.1:8443" {
		t.Fatalf("expected bare fallback normalized to 127.0.0.1:8443, got %q", kCfg.Stealth.FallbackAddr)
	}
	if len(kCfg.AllowedTargets) != 2 || kCfg.AllowedTargets[0] != "127.0.0.1:2053" || kCfg.AllowedTargets[1] != "[::1]:2054" {
		t.Fatalf("unexpected normalized allowed_targets: %v", kCfg.AllowedTargets)
	}
	if kCfg.Status.Listen != "127.0.0.1:19201" {
		t.Fatalf("expected bare status port normalized to 127.0.0.1:19201, got %q", kCfg.Status.Listen)
	}
	if kCfg.Transport.Engine != irconfig.EngineV2 ||
		kCfg.Transport.Profile != irconfig.ProfileThroughput ||
		!kCfg.Network.Multipath.Enabled ||
		kCfg.Network.Multipath.Mode != irconfig.MultipathModeStripe ||
		!kCfg.Network.Multipath.BondDualStack ||
		kCfg.Stealth.Cipher != irconfig.CipherChaCha20Poly1305 ||
		kCfg.Firewall.Backend != irconfig.FirewallBackendEBPF {
		t.Fatalf("unexpected Kharej advanced config: %+v", kCfg)
	}

	// Verify pairing token propagated engine, multipath, and cipher.
	tok, err := pairing.Decode(kharejRes.PairingToken)
	if err != nil {
		t.Fatalf("pairing.Decode: %v", err)
	}
	if tok.EffectiveEngine() != irconfig.EngineV2 ||
		tok.EffectiveMultipathMode() != irconfig.MultipathModeStripe ||
		tok.EffectiveCipher() != irconfig.CipherChaCha20Poly1305 {
		t.Fatalf("pairing token did not propagate advanced v2 fields: %+v", tok)
	}

	// 2. Iran imports that token, uses bare ports + numbered selections + Advanced v2 (ttl_poison + multipath stripes).
	iranProber := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("203.0.113.30"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("203.0.113.1"),
			},
			IPv6: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("2001:db8:10::30"),
				PrefixLen:     64,
				GatewayIP:     netip.MustParseAddr("fe80::1"),
			},
		},
	}

	iranInput := strings.Join([]string{
		"2",                    // role: 2 = iran
		kharejRes.PairingToken, // pairing token
		"",                     // accept detected 2001:db8:10::/64
		"",                     // keep profile throughput
		"vless-bare",           // forward name
		"1",                    // protocol: 1 = tcp
		"2053",                 // bare port listen -> 127.0.0.1:2053
		"28053",                // bare port target -> 127.0.0.1:28053
		"n",                    // no more forwards
		"y",                    // enable status
		"[::1]:19202",          // IPv6 loopback status
		"y",                    // configure advanced v2
		"4",                    // desync: 4 = ttl_poison
		"2",                    // poison_mode: 2 = badsum
		"7",                    // poison_ttl: 7
		"3",                    // multipath: 3 = stripe
		"y",                    // bond_dual_stack = true
		"4",                    // ipv6_stripes = 4
		"4",                    // pool sessions = 4
		"10m",                  // rotate min
		"25m",                  // rotate max
		"3",                    // firewall: 3 = nftables
		"1",                    // engine: 1 = v2
		"3",                    // cipher: 3 = chacha20poly1305
	}, "\n") + "\n"

	var iranOut bytes.Buffer
	iranRes, err := Run(ctx, Options{
		ConfigDir:      t.TempDir(),
		In:             strings.NewReader(iranInput),
		Out:            &iranOut,
		Prober:         iranProber,
		ServiceStarter: &mockServiceStarter{canStart: false},
		Plain:          true,
	})
	if err != nil {
		t.Fatalf("Iran advanced numbered Run failed: %v\nOutput:\n%s", err, iranOut.String())
	}

	iCfg, err := irconfig.Load(iranRes.ConfigPath)
	if err != nil {
		t.Fatalf("load iran config: %v", err)
	}
	if iCfg.Forwards[0].Listen != "127.0.0.1:2053" || iCfg.Forwards[0].Target != "127.0.0.1:28053" {
		t.Fatalf("expected bare forward ports normalized, got %+v", iCfg.Forwards[0])
	}
	if iCfg.Status.Listen != "[::1]:19202" {
		t.Fatalf("expected IPv6 loopback status listen, got %q", iCfg.Status.Listen)
	}
	if iCfg.Stealth.Desync.Strategy != irconfig.DesyncStrategyTTLPoison ||
		iCfg.Stealth.Desync.PoisonMode != irconfig.DesyncPoisonModeBadSum ||
		iCfg.Stealth.Desync.PoisonTTL != 7 {
		t.Fatalf("unexpected desync config: %+v", iCfg.Stealth.Desync)
	}
	if !iCfg.Network.Multipath.Enabled ||
		iCfg.Network.Multipath.Mode != irconfig.MultipathModeStripe ||
		!iCfg.Network.Multipath.BondDualStack ||
		iCfg.Network.Multipath.IPv6Stripes != 4 {
		t.Fatalf("unexpected multipath config: %+v", iCfg.Network.Multipath)
	}
	if iCfg.Pool.Sessions != 4 ||
		iCfg.Pool.RotateMinDuration.Duration != 10*time.Minute ||
		iCfg.Pool.RotateMaxDuration.Duration != 25*time.Minute ||
		iCfg.Firewall.Backend != irconfig.FirewallBackendNFTables ||
		iCfg.Transport.Engine != irconfig.EngineV2 ||
		iCfg.Stealth.Cipher != irconfig.CipherChaCha20Poly1305 {
		t.Fatalf("unexpected Iran advanced fields: %+v", iCfg)
	}
}

func TestOverwriteConfirmationSafety(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	existingPath := filepath.Join(dir, "dup-node.yaml")
	sentinel := []byte("# existing sentinel config\n")
	if err := os.WriteFile(existingPath, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}

	prober := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("198.51.100.44"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("198.51.100.1"),
			},
		},
	}

	baseInput := []string{
		"kharej",
		"dup-node",
		"",              // ipv4
		"9443",          // port
		"stateless_psk", // stealth
		"",              // allowed_targets
		"balanced",      // profile
		"203.0.113.44",  // peer IPv4
		"n",             // status
		"n",             // advanced
	}

	// 1. Declining overwrite must return ErrAborted and leave file untouched.
	var declineOut bytes.Buffer
	_, err := Run(ctx, Options{
		ConfigDir:      dir,
		In:             strings.NewReader(strings.Join(append(append([]string(nil), baseInput...), "n"), "\n") + "\n"),
		Out:            &declineOut,
		Prober:         prober,
		ServiceStarter: &mockServiceStarter{canStart: false},
	})
	if !errors.Is(err, ErrAborted) {
		t.Fatalf("expected ErrAborted on declined overwrite, got %v\nOutput:\n%s", err, declineOut.String())
	}
	afterDecline, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterDecline, sentinel) {
		t.Fatalf("existing file was modified after declining overwrite!")
	}

	// 2. Confirming overwrite replaces file cleanly.
	var confirmOut bytes.Buffer
	res, err := Run(ctx, Options{
		ConfigDir:      dir,
		In:             strings.NewReader(strings.Join(append(append([]string(nil), baseInput...), "y"), "\n") + "\n"),
		Out:            &confirmOut,
		Prober:         prober,
		ServiceStarter: &mockServiceStarter{canStart: false},
	})
	if err != nil {
		t.Fatalf("expected overwrite confirmation to succeed, got %v\nOutput:\n%s", err, confirmOut.String())
	}
	if res.ConfigPath != existingPath {
		t.Fatalf("expected ConfigPath=%s, got %s", existingPath, res.ConfigPath)
	}
	loaded, err := irconfig.Load(existingPath)
	if err != nil {
		t.Fatalf("irconfig.Load after overwrite: %v", err)
	}
	if loaded.Instance != "dup-node" || loaded.Network.TunnelPort != 9443 {
		t.Fatalf("unexpected overwritten config: %+v", loaded)
	}
}

func TestPostSetupServiceStarterAndNoStartFlag(t *testing.T) {
	ctx := context.Background()
	prober := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("198.51.100.71"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("198.51.100.1"),
			},
		},
	}

	baseInput := []string{
		"kharej",
		"svc-test",
		"",
		"9443",
		"stateless_psk",
		"",
		"balanced",
		"203.0.113.71",
		"n", // status
		"n", // advanced
	}

	t.Run("confirming systemd start enables service and prints next commands", func(t *testing.T) {
		starter := &mockServiceStarter{canStart: true, state: "active"}
		var out bytes.Buffer
		res, err := Run(ctx, Options{
			ConfigDir:      t.TempDir(),
			In:             strings.NewReader(strings.Join(append(append([]string(nil), baseInput...), ""), "\n") + "\n"), // default Y
			Out:            &out,
			Prober:         prober,
			ServiceStarter: starter,
		})
		if err != nil {
			t.Fatalf("Run failed: %v\nOutput:\n%s", err, out.String())
		}
		if !res.ServiceStarted || res.ServiceState != "active" {
			t.Fatalf("expected ServiceStarted=true state=active, got %+v", res)
		}
		if len(starter.startedInsts) != 1 || starter.startedInsts[0] != "svc-test" {
			t.Fatalf("expected EnableAndStart(svc-test), got %v", starter.startedInsts)
		}
		outStr := out.String()
		for _, want := range []string{
			"Enable and start paqet-ir@svc-test.service now? [Y/n]",
			"Enabled and started paqet-ir@svc-test.service (state: active).",
			"paqet-ir manage",
			"paqet-ir doctor --evade",
			"systemctl status paqet-ir@svc-test",
		} {
			if !strings.Contains(outStr, want) {
				t.Errorf("output missing %q:\n%s", want, outStr)
			}
		}
	})

	t.Run("declining systemd start skips EnableAndStart", func(t *testing.T) {
		starter := &mockServiceStarter{canStart: true, state: "active"}
		var out bytes.Buffer
		res, err := Run(ctx, Options{
			ConfigDir:      t.TempDir(),
			In:             strings.NewReader(strings.Join(append(append([]string(nil), baseInput...), "n"), "\n") + "\n"),
			Out:            &out,
			Prober:         prober,
			ServiceStarter: starter,
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if res.ServiceStarted || len(starter.startedInsts) != 0 {
			t.Fatalf("expected service not started when declined, got started=%v insts=%v", res.ServiceStarted, starter.startedInsts)
		}
	})

	t.Run("NoStart skips prompt completely", func(t *testing.T) {
		starter := &mockServiceStarter{canStart: true, state: "active"}
		var out bytes.Buffer
		res, err := Run(ctx, Options{
			ConfigDir:      t.TempDir(),
			In:             strings.NewReader(strings.Join(baseInput, "\n") + "\n"),
			Out:            &out,
			Prober:         prober,
			ServiceStarter: starter,
			NoStart:        true,
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if res.ServiceStarted || len(starter.startedInsts) != 0 {
			t.Fatalf("expected service not started with NoStart=true")
		}
		if strings.Contains(out.String(), "Enable and start") {
			t.Fatalf("did not expect start prompt when NoStart=true:\n%s", out.String())
		}
	})
}

func TestIranOffersIPv6RotationWhenRouted64Available(t *testing.T) {
	ctx := context.Background()
	psk := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	tokStr, err := pairing.Encode(pairing.Token{
		V:               pairing.CurrentVersion,
		Instance:        "routed64-test",
		Mode:            irconfig.ModeIPv6,
		PreferIPv6:      true,
		PeerIPv6:        "2001:db8:99::1",
		TunnelPort:      10443,
		SNI:             "v6.example.org",
		PSK:             psk,
		Profile:         irconfig.ProfileEco,
		MTUIPv4:         irconfig.DefaultMTUIPv4,
		MTUIPv6:         irconfig.DefaultMTUIPv6,
		UTLSFingerprint: "chrome",
		ZeroChatter:     true,
	})
	if err != nil {
		t.Fatalf("pairing.Encode: %v", err)
	}

	prober := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv6: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("2001:db8:a:b::42"),
				PrefixLen:     64,
				GatewayIP:     netip.MustParseAddr("fe80::1"),
			},
		},
	}

	input := strings.Join([]string{
		"iran",            // role
		tokStr,            // pairing token
		"",                // accept detected /64 rotation CIDR default (2001:db8:a:b::/64)
		"",                // keep profile eco
		"main",            // forward name
		"",                // default tcp
		"127.0.0.1:18100", // listen
		"127.0.0.1:28100", // target
		"n",               // no more forwards
		"n",               // no status
		"n",               // Guided defaults (skip advanced)
	}, "\n") + "\n"

	var out bytes.Buffer
	res, err := Run(ctx, Options{
		ConfigDir:      t.TempDir(),
		In:             strings.NewReader(input),
		Out:            &out,
		Prober:         prober,
		ServiceStarter: &mockServiceStarter{canStart: false},
	})
	if err != nil {
		t.Fatalf("Run failed: %v\nOutput:\n%s", err, out.String())
	}

	loaded, err := irconfig.Load(res.ConfigPath)
	if err != nil {
		t.Fatalf("irconfig.Load: %v", err)
	}
	if loaded.Network.IPv6RotationCIDR != "2001:db8:a:b::/64" {
		t.Fatalf("expected IPv6RotationCIDR=2001:db8:a:b::/64, got %q", loaded.Network.IPv6RotationCIDR)
	}
	if loaded.Pool.Sessions != irconfig.DefaultPoolSessions {
		t.Fatalf("expected Guided default pool sessions=%d, got %d", irconfig.DefaultPoolSessions, loaded.Pool.Sessions)
	}
}

func TestKharejManualCertAndForcePortOverride(t *testing.T) {
	ctx := context.Background()
	prober := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("198.51.100.55"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("198.51.100.1"),
			},
		},
		occupied: []OccupiedPort{
			{Protocol: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 443},
		},
		readableFiles: map[string]bool{
			"/etc/paqet-ir/certs/site.crt": true,
			"/etc/paqet-ir/certs/site.key": true,
		},
	}

	input := strings.Join([]string{
		"kharej",                       // role
		"manual-v4",                    // instance
		"",                             // detected default ipv4
		"443!",                         // force override occupied port for fallback sharing
		"tls13_real",                   // explicit stealth mode
		"site.example.com",             // manual SNI
		"/nonexistent/missing.crt",     // unreadable -> rejected!
		"/etc/paqet-ir/certs/site.crt", // readable cert
		"/etc/paqet-ir/certs/site.key", // readable key
		"127.0.0.1:8443",               // fallback_addr
		"",                             // allowed_targets empty
		"balanced",                     // profile
		"203.0.113.77",                 // Iran peer IPv4
		"n",                            // status disabled
		"n",                            // Guided defaults
	}, "\n") + "\n"

	var out bytes.Buffer
	res, err := Run(ctx, Options{
		ConfigDir:      t.TempDir(),
		In:             strings.NewReader(input),
		Out:            &out,
		Prober:         prober,
		ServiceStarter: &mockServiceStarter{canStart: false},
	})
	if err != nil {
		t.Fatalf("Run failed: %v\nOutput:\n%s", err, out.String())
	}

	loaded, err := irconfig.Load(res.ConfigPath)
	if err != nil {
		t.Fatalf("irconfig.Load: %v", err)
	}
	if loaded.Network.TunnelPort != 443 || loaded.Stealth.Mode != irconfig.StealthModeTLS13Real || loaded.Stealth.SNI != "site.example.com" {
		t.Fatalf("unexpected config: %+v", loaded)
	}
	if !strings.Contains(out.String(), "Cannot read \"/nonexistent/missing.crt\"") {
		t.Fatalf("expected unreadable file rejection in output:\n%s", out.String())
	}
}

func TestKharejStatelessPSKModeSkipsTLSAndPairsCleanly(t *testing.T) {
	ctx := context.Background()
	prober := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("198.51.100.66"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("198.51.100.1"),
			},
		},
	}

	input := strings.Join([]string{
		"kharej",        // role
		"survival-v4",   // instance
		"",              // detected default ipv4
		"9443",          // tunnel port
		"stateless_psk", // stealth mode -> skips TLS cert/SNI/fallback prompts
		"",              // allowed_targets empty
		"balanced",      // profile
		"203.0.113.88",  // Iran peer IPv4
		"n",             // status disabled
		"n",             // Guided defaults
	}, "\n") + "\n"

	var out bytes.Buffer
	res, err := Run(ctx, Options{
		ConfigDir:      t.TempDir(),
		In:             strings.NewReader(input),
		Out:            &out,
		Prober:         prober,
		ServiceStarter: &mockServiceStarter{canStart: false},
	})
	if err != nil {
		t.Fatalf("Kharej stateless_psk Run failed: %v\nOutput:\n%s", err, out.String())
	}

	loaded, err := irconfig.Load(res.ConfigPath)
	if err != nil {
		t.Fatalf("irconfig.Load: %v", err)
	}
	if err := loaded.Validate(); err != nil {
		t.Fatalf("loaded.Validate: %v", err)
	}
	if loaded.Stealth.Mode != irconfig.StealthModeStatelessPSK || loaded.Stealth.CertFile != "" || loaded.Stealth.KeyFile != "" {
		t.Fatalf("unexpected stateless_psk Kharej config: %+v", loaded)
	}

	tok, err := pairing.Decode(res.PairingToken)
	if err != nil {
		t.Fatalf("pairing.Decode: %v", err)
	}
	if tok.EffectiveStealthMode() != irconfig.StealthModeStatelessPSK {
		t.Fatalf("expected pairing token stealth_mode=stateless_psk, got %q", tok.EffectiveStealthMode())
	}
}

func TestIranManualFlowWithoutToken(t *testing.T) {
	ctx := context.Background()
	psk := base64.StdEncoding.EncodeToString([]byte("abcdef0123456789abcdef0123456789"))
	prober := &mockProber{
		snap: netdisc.LinkSnapshot{
			InterfaceName: "ens192",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "ens192",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("203.0.113.10"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("203.0.113.1"),
			},
		},
	}

	t.Run("tls13_real asks SNI and uTLS", func(t *testing.T) {
		input := strings.Join([]string{
			"iran",            // role
			"",                // skip pairing token -> manual mode
			"iran-manual",     // instance
			"ipv4",            // mode
			"198.51.100.99",   // Kharej peer IPv4
			"9443",            // tunnel port
			"tls13_real",      // stealth.mode
			"cdn.example.org", // SNI
			psk,               // PSK
			"firefox",         // uTLS fingerprint
			"y",               // zero_chatter
			"gaming",          // profile
			"game-fwd",        // forward name
			"tcp",             // proto
			"18200",           // bare port listen -> 127.0.0.1:18200
			"28200",           // bare port target -> 127.0.0.1:28200
			"n",               // no more forwards
			"n",               // no status
			"n",               // Guided defaults
		}, "\n") + "\n"

		var out bytes.Buffer
		res, err := Run(ctx, Options{
			ConfigDir:      t.TempDir(),
			In:             strings.NewReader(input),
			Out:            &out,
			Prober:         prober,
			ServiceStarter: &mockServiceStarter{canStart: false},
		})
		if err != nil {
			t.Fatalf("Run failed: %v\nOutput:\n%s", err, out.String())
		}

		loaded, err := irconfig.Load(res.ConfigPath)
		if err != nil {
			t.Fatalf("irconfig.Load: %v", err)
		}
		if loaded.Stealth.Mode != irconfig.StealthModeTLS13Real ||
			loaded.Stealth.SNI != "cdn.example.org" ||
			loaded.Stealth.UTLSFingerprint != "firefox" ||
			loaded.Transport.Profile != irconfig.ProfileGaming ||
			loaded.Forwards[0].Listen != "127.0.0.1:18200" {
			t.Fatalf("unexpected manual Iran config: %+v", loaded)
		}
	})

	t.Run("stateless_psk skips SNI prompt", func(t *testing.T) {
		input := strings.Join([]string{
			"iran",          // role
			"",              // manual mode
			"iran-psk-only", // instance
			"ipv4",          // mode
			"198.51.100.99", // Kharej peer IPv4
			"9443",          // tunnel port
			"stateless_psk", // stealth.mode -> skips SNI & uTLS
			psk,             // PSK
			"y",             // zero_chatter
			"balanced",      // profile
			"main",          // forward name
			"tcp",           // proto
			"18201",         // bare port listen
			"28201",         // bare port target
			"n",             // no more forwards
			"n",             // no status
			"n",             // Guided defaults
		}, "\n") + "\n"

		var out bytes.Buffer
		res, err := Run(ctx, Options{
			ConfigDir:      t.TempDir(),
			In:             strings.NewReader(input),
			Out:            &out,
			Prober:         prober,
			ServiceStarter: &mockServiceStarter{canStart: false},
		})
		if err != nil {
			t.Fatalf("Run failed: %v\nOutput:\n%s", err, out.String())
		}

		loaded, err := irconfig.Load(res.ConfigPath)
		if err != nil {
			t.Fatalf("irconfig.Load: %v", err)
		}
		if loaded.Stealth.Mode != irconfig.StealthModeStatelessPSK || loaded.Stealth.SNI != "" {
			t.Fatalf("expected stateless_psk with empty SNI, got mode=%q sni=%q", loaded.Stealth.Mode, loaded.Stealth.SNI)
		}
		if strings.Contains(out.String(), "TLS SNI domain") {
			t.Fatalf("expected SNI prompt to be skipped for stateless_psk:\n%s", out.String())
		}
	})
}

func TestScanProcNetDir(t *testing.T) {
	dir := t.TempDir()

	// Little-endian Linux /proc/net fixtures:
	// 00000000:01BB = 0.0.0.0:443 (TCP LISTEN = 0A)
	// 0100007F:0805 = 127.0.0.1:2053 (TCP LISTEN = 0A)
	// 0100007F:C350 = 127.0.0.1:50000 (TCP ESTABLISHED = 01 -> must be ignored!)
	tcpContent := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001",
		"   1: 0100007F:0805 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002",
		"   2: 0100007F:C350 0100007F:01BB 01 00000000:00000000 00:00000000 00000000     0        0 1003",
	}, "\n") + "\n"

	// IPv6:
	// 00000000000000000000000000000000:56CE = [::]:22222 (TCP LISTEN = 0A)
	// 00000000000000000000000001000000:1F90 = [::1]:8080 (TCP LISTEN = 0A)
	// 0000000000000000FFFF00000100007F:2B67 = ::ffff:127.0.0.1:11111 -> unmaps to 127.0.0.1:11111
	tcp6Content := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000000000000000000000000000:56CE 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001",
		"   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002",
		"   2: 0000000000000000FFFF00000100007F:2B67 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2003",
	}, "\n") + "\n"

	// UDP:
	// 3500007F:0035 = 127.0.0.53:53 (UDP UNCONN = 07)
	udpContent := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops",
		"   0: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 3001 2 0 0",
	}, "\n") + "\n"

	if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte(tcpContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tcp6"), []byte(tcp6Content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "udp"), []byte(udpContent), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ScanProcNetDir(dir)
	if err != nil {
		t.Fatalf("ScanProcNetDir failed: %v", err)
	}

	want := map[OccupiedPort]bool{
		{Protocol: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 443}:    true,
		{Protocol: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 2053}: true,
		{Protocol: "tcp", Addr: netip.MustParseAddr("::"), Port: 22222}:       true,
		{Protocol: "tcp", Addr: netip.MustParseAddr("::1"), Port: 8080}:       true,
		{Protocol: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 11111}: true,
		{Protocol: "udp", Addr: netip.MustParseAddr("127.0.0.53"), Port: 53}:  true,
	}

	if len(got) != len(want) {
		t.Fatalf("got %d sockets %v, want %d", len(got), got, len(want))
	}
	for _, s := range got {
		if !want[s] {
			t.Errorf("unexpected occupied socket: %+v", s)
		}
	}

	// Verify dual-stack wildcard collision: [::]:22222 collides with 127.0.0.1:22222.
	if c := findEndpointConflicts(got, "tcp", netip.MustParseAddrPort("127.0.0.1:22222")); len(c) != 1 {
		t.Fatalf("expected 1 conflict for 127.0.0.1:22222 against [::]:22222, got %v", c)
	}
	// Verify [::1]:8080 does NOT collide with 127.0.0.1:8080.
	if c := findEndpointConflicts(got, "tcp", netip.MustParseAddrPort("127.0.0.1:8080")); len(c) != 0 {
		t.Fatalf("expected 0 conflicts for 127.0.0.1:8080 against [::1]:8080, got %v", c)
	}
}

func TestScanCaddyCertDirs(t *testing.T) {
	root := t.TempDir()
	acmeDir := filepath.Join(root, "acme-v02.api.letsencrypt.org-directory")

	// Valid .crt + .key pair
	d1 := filepath.Join(acmeDir, "alpha.example.net")
	if err := os.MkdirAll(d1, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(d1, "alpha.example.net.crt"), []byte("cert"), 0o600)
	_ = os.WriteFile(filepath.Join(d1, "alpha.example.net.key"), []byte("key"), 0o600)

	// Valid .pem + .key pair
	d2 := filepath.Join(acmeDir, "beta.example.org")
	if err := os.MkdirAll(d2, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(d2, "beta.example.org.pem"), []byte("cert"), 0o600)
	_ = os.WriteFile(filepath.Join(d2, "beta.example.org.key"), []byte("key"), 0o600)

	// Missing .key -> must be ignored
	d3 := filepath.Join(acmeDir, "orphan.example.com")
	if err := os.MkdirAll(d3, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(d3, "orphan.example.com.crt"), []byte("cert"), 0o600)

	certs := ScanCaddyCertDirs([]string{root, filepath.Join(root, "does-not-exist")})
	if len(certs) != 2 {
		t.Fatalf("expected 2 discovered certs, got %d: %+v", len(certs), certs)
	}
	if certs[0].Domain != "alpha.example.net" || !strings.HasSuffix(certs[0].CertPath, ".crt") {
		t.Fatalf("unexpected first cert: %+v", certs[0])
	}
	if certs[1].Domain != "beta.example.org" || !strings.HasSuffix(certs[1].CertPath, ".pem") {
		t.Fatalf("unexpected second cert: %+v", certs[1])
	}
}

func TestIranPairingImportMinMTUSafeguard(t *testing.T) {
	ctx := context.Background()
	psk := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	runImport := func(t *testing.T, tokMTU4, tokMTU6 int, snap netdisc.LinkSnapshot) (*irconfig.Config, string) {
		t.Helper()
		tokStr, err := pairing.Encode(pairing.Token{
			V:               pairing.CurrentVersion,
			Instance:        "mtu-test",
			Mode:            irconfig.ModeDual,
			PreferIPv6:      true,
			PeerIPv4:        "198.51.100.20",
			PeerIPv6:        "2001:db8:3:3::20",
			TunnelPort:      9443,
			SNI:             "edge.example.net",
			PSK:             psk,
			Profile:         irconfig.ProfileBalanced,
			MTUIPv4:         tokMTU4,
			MTUIPv6:         tokMTU6,
			UTLSFingerprint: "chrome",
			ZeroChatter:     true,
		})
		if err != nil {
			t.Fatalf("pairing.Encode: %v", err)
		}

		input := strings.Join([]string{
			"iran",            // role
			tokStr,            // pairing token
			"",                // profile default
			"main",            // forward name
			"tcp",             // protocol
			"127.0.0.1:18300", // listen
			"127.0.0.1:28300", // target
			"n",               // no more forwards
			"n",               // no status
			"n",               // Guided defaults
		}, "\n") + "\n"

		var out bytes.Buffer
		res, err := Run(ctx, Options{
			ConfigDir:      t.TempDir(),
			In:             strings.NewReader(input),
			Out:            &out,
			Prober:         &mockProber{snap: snap},
			ServiceStarter: &mockServiceStarter{canStart: false},
		})
		if err != nil {
			t.Fatalf("Run failed: %v\nOutput:\n%s", err, out.String())
		}

		loaded, err := irconfig.Load(res.ConfigPath)
		if err != nil {
			t.Fatalf("irconfig.Load: %v", err)
		}
		if err := loaded.Validate(); err != nil {
			t.Fatalf("loaded.Validate() failed: %v", err)
		}
		return loaded, out.String()
	}

	t.Run("standard 1500 link leaves default token MTUs unchanged", func(t *testing.T) {
		snap := netdisc.LinkSnapshot{
			InterfaceName: "eth0",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("203.0.113.10"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("203.0.113.1"),
			},
			IPv6: &netdisc.FamilyInfo{
				InterfaceName: "eth0",
				MTU:           1500,
				LocalIP:       netip.MustParseAddr("2001:db8:1:3::1"),
				PrefixLen:     128,
				GatewayIP:     netip.MustParseAddr("fe80::1"),
			},
		}

		cfg, out := runImport(t, irconfig.DefaultMTUIPv4, irconfig.DefaultMTUIPv6, snap)
		if cfg.Network.MTUIPv4 != irconfig.DefaultMTUIPv4 {
			t.Fatalf("expected MTUIPv4=%d, got %d", irconfig.DefaultMTUIPv4, cfg.Network.MTUIPv4)
		}
		if cfg.Network.MTUIPv6 != irconfig.DefaultMTUIPv6 {
			t.Fatalf("expected MTUIPv6=%d, got %d", irconfig.DefaultMTUIPv6, cfg.Network.MTUIPv6)
		}
		if strings.Contains(out, "clamped imported mtu_") {
			t.Fatalf("did not expect MTU clamp notice for standard 1500 link:\n%s", out)
		}
	})

	t.Run("constrained local links clamp oversized server token MTUs", func(t *testing.T) {
		snap := netdisc.LinkSnapshot{
			InterfaceName: "ppp0",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "ppp0",
				MTU:           1300, // safeMaxV4 = 1300 - 80 = 1220
				LocalIP:       netip.MustParseAddr("203.0.113.10"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("203.0.113.1"),
			},
			IPv6: &netdisc.FamilyInfo{
				InterfaceName: "tun0",
				MTU:           1280, // safeMaxV6 = 1280 - 80 = 1200
				LocalIP:       netip.MustParseAddr("2001:db8:1:3::1"),
				PrefixLen:     128,
				GatewayIP:     netip.MustParseAddr("fe80::1"),
			},
		}

		cfg, out := runImport(t, 1320, 1360, snap)
		if cfg.Network.MTUIPv4 != 1220 {
			t.Fatalf("expected clamped MTUIPv4=1220, got %d", cfg.Network.MTUIPv4)
		}
		if cfg.Network.MTUIPv6 != 1200 {
			t.Fatalf("expected clamped MTUIPv6=1200, got %d", cfg.Network.MTUIPv6)
		}
		if !strings.Contains(out, "clamped imported mtu_ipv4 from 1320 to 1220") {
			t.Fatalf("expected IPv4 clamp notice in output:\n%s", out)
		}
		if !strings.Contains(out, "clamped imported mtu_ipv6 from 1360 to 1200") {
			t.Fatalf("expected IPv6 clamp notice in output:\n%s", out)
		}
	})

	t.Run("jumbo RA RouteMTU=8900 over 1500 link uses link MTU never RouteMTU", func(t *testing.T) {
		snap := netdisc.LinkSnapshot{
			InterfaceName: "ens192",
			IPv4: &netdisc.FamilyInfo{
				InterfaceName: "ens192",
				MTU:           1500, // safeMaxV4 = 1500 - 80 = 1420 (not 1460)
				RouteMTU:      8900,
				LocalIP:       netip.MustParseAddr("203.0.113.10"),
				PrefixLen:     24,
				GatewayIP:     netip.MustParseAddr("203.0.113.1"),
			},
			IPv6: &netdisc.FamilyInfo{
				InterfaceName: "ens224",
				MTU:           1500, // safeMaxV6 = 1500 - 80 = 1420; RouteMTU=8900 ignored
				RouteMTU:      8900,
				LocalIP:       netip.MustParseAddr("2001:db8:1:3::1"),
				PrefixLen:     128,
				GatewayIP:     netip.MustParseAddr("fe80::1"),
			},
		}

		cfg, out := runImport(t, 1460, irconfig.DefaultMTUIPv6, snap)
		if cfg.Network.MTUIPv4 != 1420 {
			t.Fatalf("expected MTUIPv4 clamped to 1420 (from 1500 link MTU, ignoring RouteMTU=8900), got %d", cfg.Network.MTUIPv4)
		}
		if cfg.Network.MTUIPv6 != irconfig.DefaultMTUIPv6 {
			t.Fatalf("expected MTUIPv6=%d unchanged, got %d", irconfig.DefaultMTUIPv6, cfg.Network.MTUIPv6)
		}
		if !strings.Contains(out, "clamped imported mtu_ipv4 from 1460 to 1420") {
			t.Fatalf("expected IPv4 clamp notice in output:\n%s", out)
		}

		snapV6Constrained := snap
		v6Copy := *snap.IPv6
		v6Copy.MTU = 1400
		v6Copy.RouteMTU = 8900
		snapV6Constrained.IPv6 = &v6Copy

		cfg2, out2 := runImport(t, irconfig.DefaultMTUIPv4, 1400, snapV6Constrained)
		if cfg2.Network.MTUIPv6 != 1320 {
			t.Fatalf("expected MTUIPv6 clamped to 1320 (from 1400 link MTU, ignoring RouteMTU=8900), got %d", cfg2.Network.MTUIPv6)
		}
		if !strings.Contains(out2, "clamped imported mtu_ipv6 from 1400 to 1320") {
			t.Fatalf("expected IPv6 clamp notice in output:\n%s", out2)
		}
	})
}
