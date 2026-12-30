//go:build linux

package doctor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
)

type fakeSysInspector struct {
	kernel      string
	kernelErr   error
	privs        PrivilegesInfo
	privsErr     error
	afPacketInfo string
	afPacketErr  error
	snap         netdisc.LinkSnapshot
	snapErr     error
	offloads    map[string]NICOffloadInfo
	offloadErr  error
	certs       map[string]tls.Certificate
	certErr     error
	dialErrs    map[string]error
	sockets     []ListeningSocket
	socketsErr  error
	now         time.Time
}

func newHealthyFakeSys(now time.Time) *fakeSysInspector {
	return &fakeSysInspector{
		kernel: "6.8.0-149-generic",
		privs: PrivilegesInfo{
			EffectiveUID: 0,
			CapEff:       (uint64(1) << unix.CAP_NET_RAW) | (uint64(1) << unix.CAP_NET_ADMIN) | (uint64(1) << unix.CAP_BPF) | (uint64(1) << unix.CAP_PERFMON),
			HasCapEff:    true,
		},
		afPacketInfo: "TPACKET_V3+sendmmsg (pure-Go, zero libpcap)",
		snap: netdisc.LinkSnapshot{
			Timestamp:      now,
			InterfaceName:  "nic0",
			InterfaceIndex: 2,
			LocalMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
			IPv4: &netdisc.FamilyInfo{
				InterfaceName:  "nic0",
				InterfaceIndex: 2,
				MTU:            1500,
				LocalMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
				LocalIP:        netip.MustParseAddr("198.51.100.10"),
				PrefixLen:      24,
				GatewayIP:      netip.MustParseAddr("198.51.100.1"),
				GatewayMAC:     net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0xfe},
			},
			IPv6: &netdisc.FamilyInfo{
				InterfaceName:  "nic0",
				InterfaceIndex: 2,
				MTU:            1500,
				LocalMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
				LocalIP:        netip.MustParseAddr("2001:db8:1::10"),
				PrefixLen:      64,
				GatewayIP:      netip.MustParseAddr("fe80::1"),
				GatewayMAC:     net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0xfe},
			},
		},
		offloads: map[string]NICOffloadInfo{
			"nic0": {Interface: "nic0", GRO: "on", GSO: "on", TSO: "on"},
		},
		certs:    make(map[string]tls.Certificate),
		dialErrs: make(map[string]error),
		now:      now,
	}
}

func (f *fakeSysInspector) KernelRelease() (string, error) { return f.kernel, f.kernelErr }
func (f *fakeSysInspector) Privileges() (PrivilegesInfo, error) {
	return f.privs, f.privsErr
}
func (f *fakeSysInspector) CheckAFPacket() (string, error) { return f.afPacketInfo, f.afPacketErr }
func (f *fakeSysInspector) DiscoverNetwork(context.Context, netdisc.Options) (netdisc.LinkSnapshot, error) {
	if f.snapErr != nil {
		return netdisc.LinkSnapshot{}, f.snapErr
	}
	return f.snap.Clone(), nil
}
func (f *fakeSysInspector) NICOffloads(iface string) (NICOffloadInfo, error) {
	if f.offloadErr != nil {
		return NICOffloadInfo{}, f.offloadErr
	}
	if info, ok := f.offloads[iface]; ok {
		return info, nil
	}
	return NICOffloadInfo{Interface: iface, GRO: "on", GSO: "on", TSO: "on"}, nil
}
func (f *fakeSysInspector) LoadX509KeyPair(certFile, keyFile string) (tls.Certificate, error) {
	if f.certErr != nil {
		return tls.Certificate{}, f.certErr
	}
	if c, ok := f.certs[certFile+"|"+keyFile]; ok {
		return c, nil
	}
	return tls.LoadX509KeyPair(certFile, keyFile)
}
func (f *fakeSysInspector) DialTCP(_ context.Context, addr string) error {
	if err, ok := f.dialErrs[addr]; ok {
		return err
	}
	return nil
}
func (f *fakeSysInspector) ListeningSockets() ([]ListeningSocket, error) {
	return f.sockets, f.socketsErr
}
func (f *fakeSysInspector) Now() time.Time { return f.now }

type fakeFirewallVerifier struct {
	applied bool
	detail  string
	err     error
}

func (f *fakeFirewallVerifier) VerifyApplied(context.Context, *irconfig.Config) (bool, string, error) {
	return f.applied, f.detail, f.err
}

type fakeLiveProber struct {
	rtt      time.Duration
	rstLeaks uint64
	detail   string
	err      error
}

func (f *fakeLiveProber) Probe(context.Context, *irconfig.Config, *netdisc.LinkSnapshot) (time.Duration, uint64, string, error) {
	return f.rtt, f.rstLeaks, f.detail, f.err
}

func validTestPSK() string {
	return strings.Repeat("ab", 32)
}

func newValidIranConfig() *irconfig.Config {
	cfg := &irconfig.Config{
		Role:     irconfig.RoleIran,
		Instance: "test_iran",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeDual,
			PeerIPv4:   "203.0.113.20",
			PeerIPv6:   "2001:db8:2::20",
			TunnelPort: 9443,
		},
		Stealth: irconfig.StealthConfig{
			SNI: "relay.example.test",
			PSK: validTestPSK(),
		},
		Forwards: []irconfig.ForwardConfig{
			{
				Name:     "bridge-tcp",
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
	cfg.ApplyDefaults()
	return cfg
}

func newValidKharejConfig(certFile, keyFile string) *irconfig.Config {
	cfg := &irconfig.Config{
		Role:     irconfig.RoleKharej,
		Instance: "test_kharej",
		Network: irconfig.NetworkConfig{
			Mode:       irconfig.ModeDual,
			PeerIPv4:   "198.51.100.10",
			PeerIPv6:   "2001:db8:1::10",
			TunnelPort: 9443,
		},
		Stealth: irconfig.StealthConfig{
			SNI:          "exit.example.test",
			PSK:          validTestPSK(),
			CertFile:     certFile,
			KeyFile:      keyFile,
			FallbackAddr: "127.0.0.1:18443",
		},
		AllowedTargets: []string{"127.0.0.1:28001"},
		Status: irconfig.StatusConfig{
			Enabled: true,
			Listen:  "127.0.0.1:19102",
		},
	}
	cfg.ApplyDefaults()
	return cfg
}

func makeSelfSignedCertFiles(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) (string, string, tls.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	cn := "cert.example.test"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load x509 keypair: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	tlsCert.Leaf = leaf
	return certPath, keyPath, tlsCert
}

func findCheck(t *testing.T, rep *Report, name string) CheckResult {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in report (%d checks)", name, len(rep.Checks))
	return CheckResult{}
}

func TestRun_AllPassIranAndKharej(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("iran_all_pass_no_live", func(t *testing.T) {
		sys := newHealthyFakeSys(now)
		cfg := newValidIranConfig()
		rep, err := Run(context.Background(), cfg, Options{
			Sys:      sys,
			Firewall: &fakeFirewallVerifier{applied: true, detail: "table inet paqet_ir_test_iran present"},
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if rep.HasFailures() {
			t.Fatalf("expected no failures, got:\n%s", rep.FormatText())
		}
		if len(rep.Checks) != 6 || rep.Passed != 6 || rep.Warned != 0 || rep.Failed != 0 {
			t.Fatalf("unexpected counts: len=%d pass=%d warn=%d fail=%d\n%s",
				len(rep.Checks), rep.Passed, rep.Warned, rep.Failed, rep.FormatText())
		}
		tlsCheck := findCheck(t, rep, checkNameTLSFallback)
		if tlsCheck.Status != StatusPass || !strings.Contains(strings.ToLower(tlsCheck.Summary), "skipped") {
			t.Fatalf("expected Iran TLS check skipped/PASS, got %+v", tlsCheck)
		}
	})

	t.Run("kharej_all_pass_with_live", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
		sys := newHealthyFakeSys(now)
		cfg := newValidKharejConfig(certFile, keyFile)

		rep, err := Run(context.Background(), cfg, Options{
			Live:      true,
			Sys:       sys,
			Firewall:  &fakeFirewallVerifier{applied: true, detail: "table inet paqet_ir_test_kharej active"},
			LiveProbe: &fakeLiveProber{rtt: 42 * time.Millisecond, rstLeaks: 0, detail: "tls=1.3"},
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if rep.HasFailures() || rep.Passed != 7 || rep.Warned != 0 || rep.Failed != 0 {
			t.Fatalf("expected 7 PASS checks, got pass=%d warn=%d fail=%d\n%s",
				rep.Passed, rep.Warned, rep.Failed, rep.FormatText())
		}
	})
}

func TestCheckOSAndPrivileges(t *testing.T) {
	now := time.Now()
	cfg := newValidIranConfig()

	t.Run("missing_caps_fail", func(t *testing.T) {
		sys := newHealthyFakeSys(now)
		sys.privs = PrivilegesInfo{EffectiveUID: 1000, CapEff: 0, HasCapEff: true}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameOSPrivs)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "CAP_NET_RAW") || !strings.Contains(c.Summary, "CAP_NET_ADMIN") {
			t.Fatalf("expected FAIL for missing caps, got %+v", c)
		}
		if c.Remediation == "" {
			t.Fatalf("expected remediation hint for missing caps")
		}
	})

	t.Run("non_root_with_ambient_caps_pass", func(t *testing.T) {
		sys := newHealthyFakeSys(now)
		sys.privs = PrivilegesInfo{
			EffectiveUID: 1000,
			CapEff:       (uint64(1) << unix.CAP_NET_RAW) | (uint64(1) << unix.CAP_NET_ADMIN),
			HasCapEff:    true,
		}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameOSPrivs)
		if c.Status != StatusPass {
			t.Fatalf("expected PASS with ambient caps, got %+v", c)
		}
	})

	t.Run("afpacket_unavailable_fail", func(t *testing.T) {
		sys := newHealthyFakeSys(now)
		sys.afPacketErr = errors.New("AF_PACKET TPACKET_V3 unsupported")
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameOSPrivs)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "AF_PACKET") {
			t.Fatalf("expected FAIL for unavailable AF_PACKET, got %+v", c)
		}
	})

	t.Run("parseCapEffFromStatus", func(t *testing.T) {
		sample := []byte("Name:\tpaqet-ir\nCapInh:\t0000000000000000\nCapEff:\t0000000000003000\n")
		val, ok, err := parseCapEffFromStatus(sample)
		if err != nil || !ok {
			t.Fatalf("parseCapEffFromStatus failed: ok=%v err=%v", ok, err)
		}
		priv := PrivilegesInfo{EffectiveUID: 1000, CapEff: val, HasCapEff: true}
		if !priv.HasNetRaw() || !priv.HasNetAdmin() {
			t.Fatalf("expected CapEff 0x3000 to grant CAP_NET_RAW and CAP_NET_ADMIN, got 0x%x", val)
		}
	})
}

func TestCheckConfigAndSecurity(t *testing.T) {
	now := time.Now()
	certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))

	t.Run("kharej_empty_allowed_targets_warn", func(t *testing.T) {
		cfg := newValidKharejConfig(certFile, keyFile)
		cfg.AllowedTargets = nil
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now), Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameConfigSec)
		if c.Status != StatusWarn || !strings.Contains(c.Details, "allowed_targets") {
			t.Fatalf("expected WARN for empty kharej allowed_targets, got %+v", c)
		}
	})

	t.Run("kharej_non_loopback_allowed_targets_warn", func(t *testing.T) {
		cfg := newValidKharejConfig(certFile, keyFile)
		cfg.AllowedTargets = []string{"10.0.0.5:28001"}
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now), Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameConfigSec)
		if c.Status != StatusWarn || !strings.Contains(c.Details, "not loopback") {
			t.Fatalf("expected WARN for non-loopback allowed_targets, got %+v", c)
		}
	})

	t.Run("non_loopback_status_listen_fail", func(t *testing.T) {
		cfg := newValidIranConfig()
		cfg.Status.Enabled = true
		cfg.Status.Listen = "0.0.0.0:19101"
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now), Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameConfigSec)
		if c.Status != StatusFail || !strings.Contains(c.Details, "status.listen") {
			t.Fatalf("expected FAIL for wildcard status.listen, got %+v", c)
		}
	})
}

func TestCheckNetworkAndOffloads(t *testing.T) {
	now := time.Now()

	t.Run("split_nic_and_jumbo_ra_mtu_warn", func(t *testing.T) {
		cfg := newValidIranConfig()
		sys := newHealthyFakeSys(now)
		sys.snap.IPv4.InterfaceName = "nic0"
		sys.snap.IPv4.MTU = 1500
		sys.snap.IPv6.InterfaceName = "nic1"
		sys.snap.IPv6.MTU = 1500
		sys.snap.IPv6.RouteMTU = 8900 // Simulates RA advertising jumbo MTU over 1500 link MTU
		sys.snap.IPv6.PrefixLen = 128
		sys.offloads["nic0"] = NICOffloadInfo{Interface: "nic0", GRO: "on", GSO: "on", TSO: "on"}
		sys.offloads["nic1"] = NICOffloadInfo{Interface: "nic1", GRO: "on", GSO: "on", TSO: "on"}

		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameNetOffloads)
		if c.Status != StatusWarn {
			t.Fatalf("expected WARN for RA jumbo RouteMTU 8900 > link MTU 1500, got %+v", c)
		}
		if !strings.Contains(c.Summary, "8900") || !strings.Contains(c.Summary, "1500") {
			t.Fatalf("expected summary to cite 8900 and 1500, got %q", c.Summary)
		}
		if !strings.Contains(c.Details, "split-NIC") {
			t.Fatalf("expected split-NIC note in details, got %q", c.Details)
		}
		if !strings.Contains(c.Details, "GRO-safe deframer active") {
			t.Fatalf("expected GRO-safe deframer note in details, got %q", c.Details)
		}
	})

	t.Run("configured_mtu_exceeds_link_mtu_fail", func(t *testing.T) {
		cfg := newValidIranConfig()
		cfg.Network.MTUIPv6 = 1400
		sys := newHealthyFakeSys(now)
		sys.snap.IPv6.MTU = 1280

		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameNetOffloads)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "network.mtu_ipv6") {
			t.Fatalf("expected FAIL when configured mtu_ipv6 exceeds link MTU, got %+v", c)
		}
	})

	t.Run("ipv6_rotation_cidr_on_128_warn", func(t *testing.T) {
		cfg := newValidIranConfig()
		cfg.Network.IPv6RotationCIDR = "2001:db8:1::/64"
		sys := newHealthyFakeSys(now)
		sys.snap.IPv6.PrefixLen = 128

		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameNetOffloads)
		if c.Status != StatusWarn || !strings.Contains(c.Summary, "ipv6_rotation_cidr") {
			t.Fatalf("expected WARN for rotation CIDR on /128 interface, got %+v", c)
		}
	})

	t.Run("discovery_error_fail", func(t *testing.T) {
		cfg := newValidIranConfig()
		sys := newHealthyFakeSys(now)
		sys.snapErr = errors.New("no default route")

		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameNetOffloads)
		if c.Status != StatusFail {
			t.Fatalf("expected FAIL on discovery error, got %+v", c)
		}
	})
}

func TestCheckTLSAndFallback(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("valid_cert_pass", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(-24*time.Hour), now.Add(45*24*time.Hour))
		cfg := newValidKharejConfig(certFile, keyFile)
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now), Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameTLSFallback)
		if c.Status != StatusPass {
			t.Fatalf("expected PASS for valid cert, got %+v", c)
		}
	})

	t.Run("san_mismatch_fail", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"other.example.test"}, now.Add(-24*time.Hour), now.Add(45*24*time.Hour))
		cfg := newValidKharejConfig(certFile, keyFile)
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now), Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameTLSFallback)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "does not match") {
			t.Fatalf("expected FAIL for SAN mismatch, got %+v", c)
		}
	})

	t.Run("expired_cert_fail", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(-90*24*time.Hour), now.Add(-2*time.Hour))
		cfg := newValidKharejConfig(certFile, keyFile)
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now), Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameTLSFallback)
		if c.Status != StatusFail || !strings.Contains(strings.ToLower(c.Summary), "expired") {
			t.Fatalf("expected FAIL for expired cert, got %+v", c)
		}
	})

	t.Run("not_yet_valid_cert_fail", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(24*time.Hour), now.Add(60*24*time.Hour))
		cfg := newValidKharejConfig(certFile, keyFile)
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now), Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameTLSFallback)
		if c.Status != StatusFail || !strings.Contains(strings.ToLower(c.Summary), "not yet valid") {
			t.Fatalf("expected FAIL for not-yet-valid cert, got %+v", c)
		}
	})

	t.Run("expiring_soon_lt_14d_warn", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(-70*24*time.Hour), now.Add(7*24*time.Hour))
		cfg := newValidKharejConfig(certFile, keyFile)
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now), Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameTLSFallback)
		if c.Status != StatusWarn || !strings.Contains(c.Summary, "expires in 7 day") {
			t.Fatalf("expected WARN for cert expiring in <14d, got %+v", c)
		}
	})

	t.Run("unreachable_fallback_warn", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(-24*time.Hour), now.Add(45*24*time.Hour))
		cfg := newValidKharejConfig(certFile, keyFile)
		sys := newHealthyFakeSys(now)
		sys.dialErrs[cfg.Stealth.FallbackAddr] = errors.New("connection refused")

		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameTLSFallback)
		if c.Status != StatusWarn || !strings.Contains(c.Summary, "fallback_addr") {
			t.Fatalf("expected WARN for unreachable fallback_addr, got %+v", c)
		}
	})
}

func TestCheckPortConflicts(t *testing.T) {
	now := time.Now()

	t.Run("free_ports_pass", func(t *testing.T) {
		cfg := newValidIranConfig()
		sys := newHealthyFakeSys(now)
		sys.sockets = []ListeningSocket{
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:22222")},
		}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNamePortConflict)
		if c.Status != StatusPass {
			t.Fatalf("expected PASS when ports are free, got %+v", c)
		}
	})

	t.Run("occupied_loopback_forward_fail", func(t *testing.T) {
		cfg := newValidIranConfig()
		sys := newHealthyFakeSys(now)
		sys.sockets = []ListeningSocket{
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:18001")},
		}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNamePortConflict)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "127.0.0.1:18001") {
			t.Fatalf("expected FAIL for occupied forward listen, got %+v", c)
		}
	})

	t.Run("wildcard_occupied_status_listen_fail", func(t *testing.T) {
		cfg := newValidIranConfig()
		sys := newHealthyFakeSys(now)
		sys.sockets = []ListeningSocket{
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("0.0.0.0:19101")},
		}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNamePortConflict)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "status.listen") {
			t.Fatalf("expected FAIL for occupied status.listen, got %+v", c)
		}
	})

	t.Run("kharej_tunnel_port_listener_warn", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
		cfg := newValidKharejConfig(certFile, keyFile)
		sys := newHealthyFakeSys(now)
		sys.sockets = []ListeningSocket{
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("[::]:9443")},
		}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNamePortConflict)
		if c.Status != StatusWarn || !strings.Contains(c.Summary, "tunnel_port 9443") {
			t.Fatalf("expected WARN for Kharej public listener on tunnel_port, got %+v", c)
		}
	})

	t.Run("parseProcNetSockets_ipv4_and_ipv6", func(t *testing.T) {
		encodeV4 := func(ip [4]byte) string {
			v := binary.NativeEndian.Uint32(ip[:])
			return fmt.Sprintf("%08X", v)
		}
		encodeV6 := func(ip [16]byte) string {
			var b strings.Builder
			for i := 0; i < 4; i++ {
				v := binary.NativeEndian.Uint32(ip[i*4 : (i+1)*4])
				fmt.Fprintf(&b, "%08X", v)
			}
			return b.String()
		}

		v4Loop := encodeV4([4]byte{127, 0, 0, 1})
		tcpData := fmt.Sprintf("  sl  local_address rem_address   st tx_queue rx_queue\n   0: %s:4651 00000000:0000 0A 00000000:00000000\n   1: %s:4652 00000000:0000 01 00000000:00000000\n", v4Loop, v4Loop)
		socks4, err := parseProcNetSockets("tcp", false, []byte(tcpData))
		if err != nil {
			t.Fatalf("parseProcNetSockets tcp4: %v", err)
		}
		if len(socks4) != 1 || socks4[0].Addr != netip.MustParseAddrPort("127.0.0.1:18001") {
			t.Fatalf("unexpected tcp4 sockets: %+v", socks4)
		}

		v6Loop := encodeV6([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
		udp6Data := fmt.Sprintf("  sl  local_address rem_address   st\n   0: %s:24E3 00000000000000000000000000000000:0000 07\n", v6Loop)
		socks6, err := parseProcNetSockets("udp", true, []byte(udp6Data))
		if err != nil {
			t.Fatalf("parseProcNetSockets udp6: %v", err)
		}
		if len(socks6) != 1 || socks6[0].Addr != netip.MustParseAddrPort("[::1]:9443") {
			t.Fatalf("unexpected udp6 sockets: %+v", socks6)
		}
	})

	t.Run("running_paqet_ir_self_binding_pass", func(t *testing.T) {
		cfg := newValidIranConfig()
		sys := newHealthyFakeSys(now)
		sys.sockets = []ListeningSocket{
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:18001"), PID: 4242, Process: "paqet-ir"},
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:19101"), PID: 4242, Process: "paqet-ir"},
		}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNamePortConflict)
		if c.Status != StatusPass {
			t.Fatalf("expected PASS when ports are bound by running paqet-ir, got %+v", c)
		}
		if !strings.Contains(c.Details, "127.0.0.1:18001 bound by running paqet-ir (pid=4242)") ||
			!strings.Contains(c.Details, "127.0.0.1:19101 bound by running paqet-ir (pid=4242)") {
			t.Fatalf("expected self-binding PID details, got %q", c.Details)
		}
	})

	t.Run("kharej_tunnel_port_running_paqet_ir_pass", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, now.Add(-time.Hour), now.Add(30*24*time.Hour))
		cfg := newValidKharejConfig(certFile, keyFile)
		sys := newHealthyFakeSys(now)
		sys.sockets = []ListeningSocket{
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("[::]:9443"), PID: 7777, Process: "paqet-ir"},
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:19102"), PID: 7777, Process: "paqet-ir"},
		}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNamePortConflict)
		if c.Status != StatusPass {
			t.Fatalf("expected PASS when Kharej tunnel_port and status.listen are bound by running paqet-ir, got %+v", c)
		}
		if !strings.Contains(c.Details, "[::]:9443 bound by running paqet-ir (pid=7777)") {
			t.Fatalf("expected tunnel_port self-binding detail, got %q", c.Details)
		}
	})

	t.Run("third_party_process_port_conflict_fail", func(t *testing.T) {
		cfg := newValidIranConfig()
		sys := newHealthyFakeSys(now)
		sys.sockets = []ListeningSocket{
			{Protocol: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:18001"), PID: 9001, Process: "xray"},
		}
		rep, err := Run(context.Background(), cfg, Options{Sys: sys, Firewall: &fakeFirewallVerifier{applied: true}})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNamePortConflict)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "127.0.0.1:18001") || !strings.Contains(c.Summary, "process=xray pid=9001") {
			t.Fatalf("expected FAIL with third-party process owner details, got %+v", c)
		}
	})

	t.Run("resolveSocketOwners_procfs", func(t *testing.T) {
		procRoot := t.TempDir()
		pidDir := filepath.Join(procRoot, "12345")
		fdDir := filepath.Join(pidDir, "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatalf("mkdir fdDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("paqet-ir\n"), 0o600); err != nil {
			t.Fatalf("write comm: %v", err)
		}
		if err := os.Symlink("socket:[987654]", filepath.Join(fdDir, "7")); err != nil {
			t.Fatalf("symlink socket inode: %v", err)
		}

		pidDir2 := filepath.Join(procRoot, "54321")
		fdDir2 := filepath.Join(pidDir2, "fd")
		if err := os.MkdirAll(fdDir2, 0o755); err != nil {
			t.Fatalf("mkdir fdDir2: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pidDir2, "cmdline"), []byte("/usr/local/bin/paqet-ir\x00run\x00-c\x00/etc/paqet-ir/node.yaml\x00"), 0o600); err != nil {
			t.Fatalf("write cmdline: %v", err)
		}
		if err := os.Symlink("socket:[111222]", filepath.Join(fdDir2, "8")); err != nil {
			t.Fatalf("symlink socket inode 2: %v", err)
		}

		owners := resolveSocketOwners(procRoot, map[uint64]struct{}{987654: {}, 111222: {}})
		if ow, ok := owners[987654]; !ok || ow.pid != 12345 || ow.process != "paqet-ir" {
			t.Fatalf("unexpected owner for inode 987654: ok=%v ow=%+v", ok, ow)
		}
		if ow, ok := owners[111222]; !ok || ow.pid != 54321 || ow.process != "paqet-ir" {
			t.Fatalf("unexpected owner for inode 111222: ok=%v ow=%+v", ok, ow)
		}
	})
}

func TestCheckFirewall(t *testing.T) {
	now := time.Now()
	cfg := newValidIranConfig()

	t.Run("verifier_nil_warn", func(t *testing.T) {
		rep, err := Run(context.Background(), cfg, Options{Sys: newHealthyFakeSys(now)})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameFirewall)
		if c.Status != StatusWarn {
			t.Fatalf("expected WARN when FirewallVerifier is nil, got %+v", c)
		}
	})

	t.Run("firewall_absent_fail", func(t *testing.T) {
		rep, err := Run(context.Background(), cfg, Options{
			Sys:      newHealthyFakeSys(now),
			Firewall: &fakeFirewallVerifier{applied: false, detail: "table inet paqet_ir_test_iran not found"},
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameFirewall)
		if c.Status != StatusFail || !strings.Contains(c.Remediation, "paqet-ir fw apply -c") {
			t.Fatalf("expected FAIL with fw apply remediation, got %+v", c)
		}
	})

	t.Run("firewall_applied_pass", func(t *testing.T) {
		rep, err := Run(context.Background(), cfg, Options{
			Sys:      newHealthyFakeSys(now),
			Firewall: &fakeFirewallVerifier{applied: true, detail: "table inet paqet_ir_test_iran verified"},
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameFirewall)
		if c.Status != StatusPass {
			t.Fatalf("expected PASS when firewall applied, got %+v", c)
		}
	})
}

func TestCheckLiveProbeAndDefaultProber(t *testing.T) {
	now := time.Now()
	cfg := newValidIranConfig()

	t.Run("live_pass_zero_rst_leaks", func(t *testing.T) {
		rep, err := Run(context.Background(), cfg, Options{
			Live:      true,
			Sys:       newHealthyFakeSys(now),
			Firewall:  &fakeFirewallVerifier{applied: true},
			LiveProbe: &fakeLiveProber{rtt: 18500 * time.Microsecond, rstLeaks: 0, detail: "tls=1.3"},
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameLiveProbe)
		if c.Status != StatusPass || !strings.Contains(c.Summary, "0 RST leaks") {
			t.Fatalf("expected PASS with RTT & 0 RST leaks, got %+v", c)
		}
	})

	t.Run("live_fail_rst_leaks", func(t *testing.T) {
		rep, err := Run(context.Background(), cfg, Options{
			Live:      true,
			Sys:       newHealthyFakeSys(now),
			Firewall:  &fakeFirewallVerifier{applied: true},
			LiveProbe: &fakeLiveProber{rtt: 25 * time.Millisecond, rstLeaks: 3, detail: "outbound kernel RST observed"},
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameLiveProbe)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "3 kernel RST leak") {
			t.Fatalf("expected FAIL when rstLeaks > 0, got %+v", c)
		}
	})

	t.Run("live_fail_handshake_err", func(t *testing.T) {
		rep, err := Run(context.Background(), cfg, Options{
			Live:      true,
			Sys:       newHealthyFakeSys(now),
			Firewall:  &fakeFirewallVerifier{applied: true},
			LiveProbe: &fakeLiveProber{err: errors.New("tls: handshake timeout")},
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		c := findCheck(t, rep, checkNameLiveProbe)
		if c.Status != StatusFail || !strings.Contains(c.Summary, "handshake timeout") {
			t.Fatalf("expected FAIL on handshake error, got %+v", c)
		}
	})

	t.Run("default_live_prober_iran_loopback_tls13", func(t *testing.T) {
		certFile, keyFile, tlsCert := makeSelfSignedCertFiles(t, []string{"relay.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
		_ = certFile
		_ = keyFile

		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2"},
		})
		if err != nil {
			t.Fatalf("tls listen: %v", err)
		}
		defer ln.Close()

		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			if tc, ok := conn.(*tls.Conn); ok {
				_ = tc.Handshake()
			}
		}()

		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		iranCfg := newValidIranConfig()
		iranCfg.Network.Mode = irconfig.ModeIPv4
		iranCfg.Network.PeerIPv4 = "127.0.0.1"
		iranCfg.Network.TunnelPort = port

		pool := x509.NewCertPool()
		pool.AddCert(tlsCert.Leaf)
		prober := &DefaultLiveProber{RootCAs: pool}

		rtt, leaks, detail, err := prober.Probe(context.Background(), iranCfg, nil)
		if err != nil {
			t.Fatalf("DefaultLiveProber.Probe failed: %v", err)
		}
		if leaks != 0 || rtt <= 0 || !strings.Contains(detail, "tls=1.3") {
			t.Fatalf("unexpected probe output: rtt=%v leaks=%d detail=%q", rtt, leaks, detail)
		}
	})

	t.Run("default_live_prober_kharej_self_handshake", func(t *testing.T) {
		certFile, keyFile, _ := makeSelfSignedCertFiles(t, []string{"exit.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
		fbLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("fallback listen: %v", err)
		}
		defer fbLn.Close()
		go func() {
			if c, err := fbLn.Accept(); err == nil {
				_ = c.Close()
			}
		}()

		khCfg := newValidKharejConfig(certFile, keyFile)
		khCfg.Stealth.FallbackAddr = fbLn.Addr().String()

		rtt, leaks, detail, err := NewDefaultLiveProber().Probe(context.Background(), khCfg, nil)
		if err != nil {
			t.Fatalf("DefaultLiveProber kharej probe failed: %v", err)
		}
		if leaks != 0 || rtt <= 0 || !strings.Contains(detail, "TLS 1.3 self-handshake OK") {
			t.Fatalf("unexpected kharej probe output: rtt=%v leaks=%d detail=%q", rtt, leaks, detail)
		}
	})

	t.Run("default_live_prober_iran_stateless_psk_skips_tls", func(t *testing.T) {
		iranCfg := newValidIranConfig()
		iranCfg.Stealth.Mode = irconfig.StealthModeStatelessPSK
		iranCfg.Network.Mode = irconfig.ModeIPv4
		// Unreachable port: would fail immediately if plain tls.Client dial were attempted.
		iranCfg.Network.PeerIPv4 = "127.0.0.1"
		iranCfg.Network.TunnelPort = 1

		rtt, leaks, detail, err := NewDefaultLiveProber().Probe(context.Background(), iranCfg, nil)
		if err != nil {
			t.Fatalf("expected stateless_psk Iran live probe to skip plain TLS without error, got: %v", err)
		}
		if rtt != 0 || leaks != 0 || !strings.Contains(detail, "stateless_psk") {
			t.Fatalf("unexpected stateless_psk probe output: rtt=%v leaks=%d detail=%q", rtt, leaks, detail)
		}
	})
}

func TestReportFormatting_JSONAndText(t *testing.T) {
	now := time.Now()
	cfg := newValidIranConfig()
	sys := newHealthyFakeSys(now)
	sys.snap.IPv6.RouteMTU = 8900 // WARN
	sys.sockets = []ListeningSocket{
		{Protocol: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:18001")}, // FAIL
	}

	rep, err := Run(context.Background(), cfg, Options{
		Sys:      sys,
		Firewall: &fakeFirewallVerifier{applied: true},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !rep.HasFailures() {
		t.Fatalf("expected HasFailures() == true")
	}

	rawJSON, err := rep.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal FormatJSON output: %v\n%s", err, string(rawJSON))
	}
	if decoded.Instance != cfg.Instance || decoded.Role != cfg.Role {
		t.Fatalf("JSON metadata mismatch: %+v", decoded)
	}
	if decoded.Passed != rep.Passed || decoded.Warned != rep.Warned || decoded.Failed != rep.Failed || len(decoded.Checks) != len(rep.Checks) {
		t.Fatalf("JSON counters mismatch: got=%+v want=%+v", decoded, rep)
	}

	txt := rep.FormatText()
	for _, want := range []string{
		"instance=" + cfg.Instance,
		"role=" + cfg.Role,
		"[PASS]",
		"[WARN]",
		"[FAIL]",
		"Remediation:",
		fmt.Sprintf("Summary: %d passed, %d warned, %d failed", rep.Passed, rep.Warned, rep.Failed),
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("FormatText missing %q:\n%s", want, txt)
		}
	}

	// Ensure hex package import stays useful for sanity-checking PSK test helper.
	if b, err := hex.DecodeString(validTestPSK()); err != nil || len(b) != 32 {
		t.Fatalf("invalid test PSK helper")
	}
}

func TestHelpersAndNilConfig(t *testing.T) {
	if _, err := Run(context.Background(), nil, Options{}); err == nil {
		t.Fatalf("expected error for nil config")
	}

	off := parseEthtoolOutput("nic0", []byte(
		"Features for nic0:\n"+
			"tcp-segmentation-offload: on\n"+
			"generic-segmentation-offload: on\n"+
			"generic-receive-offload: on\n",
	))
	if off.GRO != "on" || off.GSO != "on" || off.TSO != "on" {
		t.Fatalf("unexpected parseEthtoolOutput result: %+v", off)
	}

	// Non-root read-only procfs smoke check on Linux host.
	sys := NewLinuxSystemInspector()
	if rel, err := sys.KernelRelease(); err != nil || strings.TrimSpace(rel) == "" {
		t.Fatalf("KernelRelease failed: rel=%q err=%v", rel, err)
	}
	if _, err := sys.Privileges(); err != nil {
		t.Fatalf("Privileges failed: %v", err)
	}
	if _, err := sys.ListeningSockets(); err != nil {
		t.Fatalf("ListeningSockets failed: %v", err)
	}
}

func TestRun_EvadeReadiness_TextAndJSON(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	sys := newHealthyFakeSys(now)
	cfg := newValidIranConfig()
	cfg.Stealth.Desync.Strategy = irconfig.DesyncStrategyAuto
	cfg.Network.Multipath.Enabled = true
	cfg.Network.Multipath.Mode = irconfig.MultipathModeAuto
	cfg.Network.Multipath.IPv6Stripes = 2
	cfg.Network.Multipath.BondDualStack = true
	cfg.ApplyDefaults()

	hwTrue := true
	rep, err := Run(context.Background(), cfg, Options{
		Evade:       true,
		Sys:         sys,
		Firewall:    &fakeFirewallVerifier{applied: true, detail: "ebpf_tcx active"},
		HardwareAES: &hwTrue,
	})
	if err != nil {
		t.Fatalf("Run(--evade) unexpected error: %v", err)
	}
	if rep.HasFailures() || rep.Warned != 0 {
		t.Fatalf("expected zero failures/warnings for healthy S-Tier host, got passed=%d warned=%d failed=%d:\n%s",
			rep.Passed, rep.Warned, rep.Failed, rep.FormatText())
	}
	if rep.Evade == nil {
		t.Fatalf("expected EvadeReadiness populated in Report")
	}
	if !rep.Evade.AFPacketReady || !rep.Evade.CapNetRaw || !rep.Evade.HardwareAES ||
		rep.Evade.PreferredCipher != "AES-128-GCM (HW AES)" ||
		!rep.Evade.EBPFTCXReady || rep.Evade.RSTGuardBackend != "ebpf_tcx" ||
		!rep.Evade.DualStackReady || !rep.Evade.IPv6Slash64Ready || !rep.Evade.MultiPathReady {
		t.Fatalf("unexpected EvadeReadiness struct: %+v", rep.Evade)
	}

	txt := rep.FormatText()
	for _, want := range []string{
		checkNameEvadeAFPacket,
		"AF_PACKET TPACKET_V3 ready",
		checkNameEvadeCrypto,
		"AES-128-GCM (HW AES)",
		checkNameEvadeRSTGuard,
		"eBPF TCX egress guard ready",
		checkNameEvadeDesync,
		"none, split_disorder, ttl_poison, stateless_psk, custom_flags, auto",
		checkNameEvadeMultiPath,
		"Dual-Stack (IPv4+IPv6) and IPv6 /64 striping ready",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("FormatText(--evade) missing %q:\n%s", want, txt)
		}
	}

	rawJSON, err := rep.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal FormatJSON failed: %v\n%s", err, string(rawJSON))
	}
	if decoded.Evade == nil || decoded.Evade.RSTGuardBackend != "ebpf_tcx" || len(decoded.Evade.DesyncStrategies) != 6 {
		t.Fatalf("unexpected JSON evade block: %+v\nraw:\n%s", decoded.Evade, string(rawJSON))
	}
}

func TestRun_EvadeHostOnlyAndLegacyFallback(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	t.Run("host_only_without_config", func(t *testing.T) {
		sys := newHealthyFakeSys(now)
		hwFalse := false
		rep, err := Run(context.Background(), nil, Options{
			Evade:       true,
			Sys:         sys,
			HardwareAES: &hwFalse,
		})
		if err != nil {
			t.Fatalf("Run(nil, Evade:true) unexpected error: %v", err)
		}
		if rep.Instance != "host" || rep.Role != "evade" || len(rep.Checks) != 5 {
			t.Fatalf("unexpected host-only evade report metadata/checks: instance=%q role=%q checks=%d",
				rep.Instance, rep.Role, len(rep.Checks))
		}
		if rep.HasFailures() {
			t.Fatalf("unexpected failures:\n%s", rep.FormatText())
		}
		if rep.Evade == nil || rep.Evade.HardwareAES || rep.Evade.PreferredCipher != "ChaCha20-Poly1305" {
			t.Fatalf("expected ChaCha20-Poly1305 when HardwareAES=false, got %+v", rep.Evade)
		}
		if !strings.Contains(rep.FormatText(), "ChaCha20-Poly1305") {
			t.Fatalf("expected ChaCha20-Poly1305 in text output:\n%s", rep.FormatText())
		}
	})

	t.Run("kernel_lt_6_6_nftables_fallback_and_single_stack", func(t *testing.T) {
		sys := newHealthyFakeSys(now)
		sys.kernel = "5.15.0-101-generic"
		sys.snap.IPv6 = nil
		hwFalse := false

		cfg := newValidIranConfig()
		cfg.Network.Mode = irconfig.ModeIPv4
		cfg.Network.PeerIPv6 = ""
		cfg.Firewall.Backend = irconfig.FirewallBackendAuto
		cfg.ApplyDefaults()

		rep, err := Run(context.Background(), cfg, Options{
			Evade:       true,
			Sys:         sys,
			Firewall:    &fakeFirewallVerifier{applied: true, detail: "nftables active"},
			HardwareAES: &hwFalse,
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if rep.HasFailures() {
			t.Fatalf("expected warnings (not failures) on kernel 5.15 auto fallback:\n%s", rep.FormatText())
		}
		if rep.Evade == nil || rep.Evade.EBPFTCXReady || rep.Evade.RSTGuardBackend != "nftables" || rep.Evade.MultiPathReady {
			t.Fatalf("unexpected legacy EvadeReadiness: %+v", rep.Evade)
		}
		if !strings.Contains(rep.FormatText(), "nftables fallback ready") {
			t.Fatalf("expected nftables fallback notice in output:\n%s", rep.FormatText())
		}

		// Explicitly forcing firewall.backend=ebpf on kernel < 6.6 must FAIL.
		cfg.Firewall.Backend = irconfig.FirewallBackendEBPF
		repStrict, err := Run(context.Background(), cfg, Options{
			Evade:       true,
			Sys:         sys,
			Firewall:    &fakeFirewallVerifier{applied: true, detail: "nftables active"},
			HardwareAES: &hwFalse,
		})
		if err != nil {
			t.Fatalf("Run strict ebpf failed: %v", err)
		}
		if !repStrict.HasFailures() {
			t.Fatalf("expected FAIL when firewall.backend=ebpf on kernel 5.15:\n%s", repStrict.FormatText())
		}
	})

	t.Run("kernel_ge_6_6_missing_cap_bpf_perfmon_warns_and_falls_back", func(t *testing.T) {
		sys := newHealthyFakeSys(now)
		// Only CAP_NET_RAW + CAP_NET_ADMIN (missing CAP_BPF + CAP_PERFMON).
		sys.privs.CapEff = (uint64(1) << unix.CAP_NET_RAW) | (uint64(1) << unix.CAP_NET_ADMIN)
		hwTrue := true

		cfg := newValidIranConfig()
		cfg.Firewall.Backend = irconfig.FirewallBackendAuto
		cfg.ApplyDefaults()

		rep, err := Run(context.Background(), cfg, Options{
			Evade:       true,
			Sys:         sys,
			Firewall:    &fakeFirewallVerifier{applied: true, detail: "nftables active"},
			HardwareAES: &hwTrue,
		})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if rep.HasFailures() {
			t.Fatalf("expected WARN (not FAIL) when CAP_BPF/CAP_PERFMON missing in auto mode:\n%s", rep.FormatText())
		}
		if rep.Evade == nil || rep.Evade.EBPFTCXReady || rep.Evade.RSTGuardBackend != "nftables" {
			t.Fatalf("expected ebpf_tcx_ready=false and nftables fallback without CAP_BPF/CAP_PERFMON, got %+v", rep.Evade)
		}
		if !strings.Contains(rep.FormatText(), "CAP_BPF") {
			t.Fatalf("expected CAP_BPF guidance in output:\n%s", rep.FormatText())
		}

		// Explicitly forcing firewall.backend=ebpf without CAP_BPF+CAP_PERFMON must FAIL.
		cfg.Firewall.Backend = irconfig.FirewallBackendEBPF
		repStrict, err := Run(context.Background(), cfg, Options{
			Evade:       true,
			Sys:         sys,
			Firewall:    &fakeFirewallVerifier{applied: true, detail: "nftables active"},
			HardwareAES: &hwTrue,
		})
		if err != nil {
			t.Fatalf("Run strict ebpf failed: %v", err)
		}
		if !repStrict.HasFailures() {
			t.Fatalf("expected FAIL when firewall.backend=ebpf lacks CAP_BPF+CAP_PERFMON:\n%s", repStrict.FormatText())
		}
	})
}

func TestSystemdUnit_GrantsBPFAndPerfmonWithoutSysAdmin(t *testing.T) {
	unitPath := filepath.Join("..", "..", "deploy", "systemd", "paqet-ir@.service")
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read systemd unit %s: %v", unitPath, err)
	}
	content := string(raw)
	for _, want := range []string{
		"CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_BPF CAP_PERFMON",
		"AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_BPF CAP_PERFMON",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("systemd unit missing %q", want)
		}
	}
	if strings.Contains(content, "CAP_SYS_ADMIN") {
		t.Errorf("systemd unit must NOT grant CAP_SYS_ADMIN")
	}
}

func TestParseKernelMajorMinor(t *testing.T) {
	cases := []struct {
		in      string
		major   int
		minor   int
		wantOK  bool
	}{
		{in: "6.8.0-149-generic", major: 6, minor: 8, wantOK: true},
		{in: "6.6.1", major: 6, minor: 6, wantOK: true},
		{in: "5.15.0-101-generic", major: 5, minor: 15, wantOK: true},
		{in: "6.12", major: 6, minor: 12, wantOK: true},
		{in: "", wantOK: false},
		{in: "invalid", wantOK: false},
	}
	for _, tc := range cases {
		maj, min, ok := parseKernelMajorMinor(tc.in)
		if ok != tc.wantOK || maj != tc.major || min != tc.minor {
			t.Errorf("parseKernelMajorMinor(%q) = (%d, %d, %v), want (%d, %d, %v)",
				tc.in, maj, min, ok, tc.major, tc.minor, tc.wantOK)
		}
	}
}
