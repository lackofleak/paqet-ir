//go:build linux

package netdisc

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type mockProvider struct {
	mu      sync.RWMutex
	links   map[int]LinkInfo
	routes4 []RouteInfo
	routes6 []RouteInfo
	addrs4  map[int][]AddrInfo
	addrs6  map[int][]AddrInfo
	neighs4 map[int][]NeighInfo
	neighs6 map[int][]NeighInfo
}

func newMockProvider() *mockProvider {
	return &mockProvider{
		links:   make(map[int]LinkInfo),
		addrs4:  make(map[int][]AddrInfo),
		addrs6:  make(map[int][]AddrInfo),
		neighs4: make(map[int][]NeighInfo),
		neighs6: make(map[int][]NeighInfo),
	}
}

func (m *mockProvider) LinkByName(name string) (LinkInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, l := range m.links {
		if l.Name == name {
			return l, nil
		}
	}
	return LinkInfo{}, errors.New("link not found")
}

func (m *mockProvider) LinkByIndex(index int) (LinkInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	l, ok := m.links[index]
	if !ok {
		return LinkInfo{}, errors.New("link index not found")
	}
	return l, nil
}

func (m *mockProvider) RouteList(linkIndex int, family int) ([]RouteInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.routes4
	if family == unix.AF_INET6 {
		src = m.routes6
	}
	var out []RouteInfo
	for _, r := range src {
		if linkIndex == 0 || r.LinkIndex == linkIndex {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *mockProvider) AddrList(linkIndex int, family int) ([]AddrInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if family == unix.AF_INET6 {
		return append([]AddrInfo(nil), m.addrs6[linkIndex]...), nil
	}
	return append([]AddrInfo(nil), m.addrs4[linkIndex]...), nil
}

func (m *mockProvider) NeighList(linkIndex int, family int) ([]NeighInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if family == unix.AF_INET6 {
		return append([]NeighInfo(nil), m.neighs6[linkIndex]...), nil
	}
	return append([]NeighInfo(nil), m.neighs4[linkIndex]...), nil
}

type mockProber struct {
	calls atomic.Int32
	onHit func(attempt int32, iface string, gw netip.Addr)
}

func (p *mockProber) Probe(_ context.Context, ifaceName string, gatewayIP netip.Addr, _ netip.Addr) error {
	n := p.calls.Add(1)
	if p.onHit != nil {
		p.onHit(n, ifaceName, gatewayIP)
	}
	return nil
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	if err != nil {
		t.Fatalf("bad MAC %q: %v", s, err)
	}
	return mac
}

func TestDiscoverDualStackDistinctGatewaysAndLinkLocalIPv6(t *testing.T) {
	mp := newMockProvider()
	mp.links[2] = LinkInfo{Index: 2, Name: "ens3", HardwareAddr: mustMAC(t, "52:54:00:11:22:33")}

	// IPv4 default route (with higher-metric backup route that must be ignored)
	_, zeroV4, _ := net.ParseCIDR("0.0.0.0/0")
	mp.routes4 = []RouteInfo{
		{LinkIndex: 2, Dst: zeroV4, Gw: net.ParseIP("198.51.100.254"), Priority: 500},
		{LinkIndex: 2, Dst: nil, Gw: net.ParseIP("198.51.100.1"), Priority: 100},
	}
	// IPv6 default route via link-local fe80::1
	_, zeroV6, _ := net.ParseCIDR("::/0")
	mp.routes6 = []RouteInfo{
		{LinkIndex: 2, Dst: zeroV6, Gw: net.ParseIP("fe80::1"), Priority: 100},
	}

	mp.addrs4[2] = []AddrInfo{
		{IP: net.ParseIP("169.254.1.5"), Flags: unix.IFA_F_PERMANENT},
		{IP: net.ParseIP("10.0.0.5"), Flags: unix.IFA_F_PERMANENT},
		{IP: net.ParseIP("198.51.100.10"), Flags: unix.IFA_F_PERMANENT},
	}
	mp.addrs6[2] = []AddrInfo{
		{IP: net.ParseIP("fe80::5054:ff:fe11:2233"), Flags: unix.IFA_F_PERMANENT},
		{IP: net.ParseIP("2001:db8:100::99"), Flags: unix.IFA_F_TEMPORARY},
		{IP: net.ParseIP("2001:db8:100::88"), Flags: unix.IFA_F_DEPRECATED},
		{IP: net.ParseIP("2001:db8:100::10"), Flags: unix.IFA_F_PERMANENT},
	}

	gwV4MAC := mustMAC(t, "00:16:3e:aa:bb:01")
	gwV6MAC := mustMAC(t, "00:16:3e:cc:dd:02")
	mp.neighs4[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: net.ParseIP("198.51.100.1"), HardwareAddr: gwV4MAC},
	}
	mp.neighs6[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: net.ParseIP("fe80::1"), HardwareAddr: gwV6MAC},
	}

	prober := &mockProber{}
	d := NewDiscovererWithDeps(mp, prober)
	snap, err := d.Discover(context.Background(), Options{Mode: "dual"})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if prober.calls.Load() != 0 {
		t.Errorf("expected 0 active neighbor probes when both gateways are REACHABLE, got %d", prober.calls.Load())
	}
	if snap.InterfaceName != "ens3" || snap.InterfaceIndex != 2 {
		t.Errorf("unexpected primary interface: %+v", snap)
	}
	if snap.IPv4 == nil || snap.IPv4.LocalIP != netip.MustParseAddr("198.51.100.10") || snap.IPv4.GatewayIP != netip.MustParseAddr("198.51.100.1") || snap.IPv4.GatewayMAC.String() != gwV4MAC.String() {
		t.Errorf("unexpected IPv4 discovery result: %+v", snap.IPv4)
	}
	if snap.IPv6 == nil || snap.IPv6.LocalIP != netip.MustParseAddr("2001:db8:100::10") || snap.IPv6.GatewayIP != netip.MustParseAddr("fe80::1") || snap.IPv6.GatewayMAC.String() != gwV6MAC.String() {
		t.Errorf("unexpected IPv6 discovery result: %+v", snap.IPv6)
	}
}

func TestActiveNeighborProbeFallbackOnStaleAndMissing(t *testing.T) {
	mp := newMockProvider()
	mp.links[2] = LinkInfo{Index: 2, Name: "eth0", HardwareAddr: mustMAC(t, "52:54:00:11:22:33")}
	mp.routes6 = []RouteInfo{
		{LinkIndex: 2, Dst: nil, Gw: net.ParseIP("fe80::1"), Priority: 100},
	}
	mp.addrs6[2] = []AddrInfo{
		{IP: net.ParseIP("2001:db8:100::10"), Flags: unix.IFA_F_PERMANENT},
	}
	// Start with STALE neighbor entry (must trigger active probe!)
	mp.neighs6[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET6, State: netlink.NUD_STALE, IP: net.ParseIP("fe80::1"), HardwareAddr: mustMAC(t, "de:ad:be:ef:00:01")},
	}

	refreshedMAC := mustMAC(t, "00:16:3e:77:88:99")
	prober := &mockProber{
		onHit: func(attempt int32, _ string, _ netip.Addr) {
			if attempt == 2 {
				mp.mu.Lock()
				mp.neighs6[2] = []NeighInfo{
					{LinkIndex: 2, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: net.ParseIP("fe80::1"), HardwareAddr: refreshedMAC},
				}
				mp.mu.Unlock()
			}
		},
	}

	d := NewDiscovererWithDeps(mp, prober)
	snap, err := d.Discover(context.Background(), Options{
		Mode:          "ipv6",
		ProbeRetries:  4,
		ProbeInterval: 5 * time.Millisecond,
		ProbeTimeout:  50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("expected discovery to succeed after neighbor probe refresh, got: %v", err)
	}
	if got := prober.calls.Load(); got != 2 {
		t.Errorf("expected 2 probe attempts before REACHABLE, got %d", got)
	}
	if snap.IPv6.GatewayMAC.String() != refreshedMAC.String() {
		t.Errorf("expected refreshed MAC %s, got %s", refreshedMAC, snap.IPv6.GatewayMAC)
	}

	// Now test persistent FAILED neighbor -> must error after bounded retries.
	mp.mu.Lock()
	mp.neighs6[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET6, State: netlink.NUD_FAILED, IP: net.ParseIP("fe80::1"), HardwareAddr: nil},
	}
	mp.mu.Unlock()

	failProber := &mockProber{}
	dFail := NewDiscovererWithDeps(mp, failProber)
	_, err = dFail.Discover(context.Background(), Options{
		Mode:          "ipv6",
		ProbeRetries:  3,
		ProbeInterval: 5 * time.Millisecond,
		ProbeTimeout:  50 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected error when gateway neighbor remains FAILED after bounded retries")
	}
	if got := failProber.calls.Load(); got != 3 {
		t.Errorf("expected exactly 3 bounded probe attempts, got %d", got)
	}
}

func TestWatcherEmitsOnGatewayMACFailoverOnly(t *testing.T) {
	mp := newMockProvider()
	mp.links[2] = LinkInfo{Index: 2, Name: "eth0", HardwareAddr: mustMAC(t, "52:54:00:11:22:33")}
	mp.routes4 = []RouteInfo{
		{LinkIndex: 2, Dst: nil, Gw: net.ParseIP("203.0.113.1"), Priority: 100},
	}
	mp.addrs4[2] = []AddrInfo{
		{IP: net.ParseIP("203.0.113.20"), Flags: unix.IFA_F_PERMANENT},
	}
	mac1 := mustMAC(t, "00:16:3e:00:00:01")
	mac2 := mustMAC(t, "00:16:3e:00:00:02")
	mp.neighs4[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: net.ParseIP("203.0.113.1"), HardwareAddr: mac1},
	}

	d := NewDiscovererWithDeps(mp, &mockProber{})
	w := NewWatcher(d, Options{Mode: "ipv4"}, 15*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	updates, err := w.Start(ctx)
	if err != nil {
		t.Fatalf("Watcher.Start failed: %v", err)
	}

	latest, ok := w.Latest()
	if !ok || latest.IPv4.GatewayMAC.String() != mac1.String() {
		t.Fatalf("expected initial Latest MAC=%s, got ok=%v snap=%+v", mac1, ok, latest)
	}

	// Ensure no spurious emission while MAC is unchanged (even if NeighborState toggles REACHABLE -> DELAY).
	mp.mu.Lock()
	mp.neighs4[2][0].State = netlink.NUD_DELAY
	mp.mu.Unlock()

	select {
	case unexpected := <-updates:
		t.Fatalf("did not expect snapshot update when topology did not change: %+v", unexpected)
	case <-time.After(45 * time.Millisecond):
	}

	// Simulate VRRP / hypervisor gateway MAC failover.
	mp.mu.Lock()
	mp.neighs4[2][0].State = netlink.NUD_REACHABLE
	mp.neighs4[2][0].HardwareAddr = mac2
	mp.mu.Unlock()

	select {
	case updated := <-updates:
		if updated.IPv4 == nil || updated.IPv4.GatewayMAC.String() != mac2.String() {
			t.Fatalf("expected updated gateway MAC %s, got %+v", mac2, updated.IPv4)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for gateway MAC change notification")
	}

	latest2, ok := w.Latest()
	if !ok || latest2.IPv4.GatewayMAC.String() != mac2.String() {
		t.Fatalf("expected Latest() to reflect new MAC %s, got %+v", mac2, latest2.IPv4)
	}

	cancel()
	// Updates channel should close promptly after context cancel.
	select {
	case _, open := <-updates:
		if open {
			// Drain at most one buffered event if racing with cancel.
			select {
			case _, stillOpen := <-updates:
				if stillOpen {
					t.Fatal("expected updates channel to close after cancel")
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("timed out waiting for updates channel close")
			}
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timed out waiting for updates channel close")
	}
}

type mockNHProvider struct {
	*mockProvider
	nexthops map[uint32]struct {
		linkIndex int
		gw        net.IP
	}
	routeGetResp map[string][]RouteInfo
}

func (m *mockNHProvider) ResolveNexthop(nhid uint32, _ int) (int, net.IP, error) {
	nh, ok := m.nexthops[nhid]
	if !ok {
		return 0, nil, errors.New("nexthop not found")
	}
	return nh.linkIndex, nh.gw, nil
}

func (m *mockNHProvider) RouteGet(dst net.IP) ([]RouteInfo, error) {
	if r, ok := m.routeGetResp[dst.String()]; ok {
		return r, nil
	}
	if r, ok := m.routeGetResp["*"]; ok {
		return r, nil
	}
	return nil, errors.New("no route")
}

func TestDiscoverKernel70NhidFallbackAndResolution(t *testing.T) {
	// Simulates Ubuntu 26.04 / Linux 7.0.0 Kharej exit host:
	// - IPv4 on eth0 (MTU 1500), metric 100
	// - IPv6 on eth0: metric 100 default route backed by nhid (Gw == nil)
	//   alongside metric 1024 default route via fe80::2:ff:fe00:1, /64 prefix.
	mp := newMockProvider()
	mp.links[2] = LinkInfo{
		Index:        2,
		Name:         "eth0",
		MTU:          1500,
		HardwareAddr: mustMAC(t, "02:00:5e:20:00:11"),
	}

	_, zeroV4, _ := net.ParseCIDR("0.0.0.0/0")
	_, zeroV6, _ := net.ParseCIDR("::/0")

	mp.routes4 = []RouteInfo{
		{LinkIndex: 2, Dst: zeroV4, Gw: net.ParseIP("203.0.113.1"), Priority: 100},
	}
	mp.routes6 = []RouteInfo{
		{LinkIndex: 0, Dst: zeroV6, Gw: nil, NexthopID: 2665787031, Priority: 100},
		{LinkIndex: 2, Dst: zeroV6, Gw: net.ParseIP("fe80::2:ff:fe00:1"), Priority: 1024},
	}

	mp.addrs4[2] = []AddrInfo{
		{IP: net.ParseIP("203.0.113.192"), PrefixLen: 24, Flags: unix.IFA_F_PERMANENT},
	}
	mp.addrs6[2] = []AddrInfo{
		{IP: net.ParseIP("2001:db8:200::192"), PrefixLen: 64, Flags: unix.IFA_F_PERMANENT},
	}

	gwMAC := mustMAC(t, "02:00:5e:20:00:01")
	mp.neighs4[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: net.ParseIP("203.0.113.1"), HardwareAddr: gwMAC},
	}
	mp.neighs6[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: net.ParseIP("fe80::2:ff:fe00:1"), HardwareAddr: gwMAC},
	}

	// Subtest 1: Plain provider without NexthopResolver cleanly falls back to metric-1024 fe80:: route.
	d := NewDiscovererWithDeps(mp, &mockProber{})
	snap, err := d.Discover(context.Background(), Options{Mode: "dual"})
	if err != nil {
		t.Fatalf("Discover failed on nhid fallback: %v", err)
	}
	if snap.IPv4 == nil || snap.IPv4.MTU != 1500 || snap.IPv4.PrefixLen != 24 {
		t.Fatalf("unexpected IPv4 snapshot: %+v", snap.IPv4)
	}
	if snap.IPv6 == nil {
		t.Fatal("expected IPv6 snapshot, got nil")
	}
	if snap.IPv6.GatewayIP != netip.MustParseAddr("fe80::2:ff:fe00:1") {
		t.Errorf("expected IPv6 gateway fe80::2:ff:fe00:1, got %s", snap.IPv6.GatewayIP)
	}
	if snap.IPv6.MTU != 1500 || snap.IPv6.PrefixLen != 64 || !snap.IPv6.SupportsIPv6Rotation() {
		t.Errorf("expected MTU=1500 PrefixLen=64 SupportsIPv6Rotation=true, got MTU=%d PrefixLen=%d rot=%v",
			snap.IPv6.MTU, snap.IPv6.PrefixLen, snap.IPv6.SupportsIPv6Rotation())
	}
	pfx, ok := snap.IPv6.LocalPrefix()
	if !ok || pfx.String() != "2001:db8:200::/64" {
		t.Errorf("expected LocalPrefix 2001:db8:200::/64, got %v (ok=%v)", pfx, ok)
	}

	// Subtest 2: NexthopResolver resolves metric-100 nhid directly to a preferred gateway.
	nhGwMAC := mustMAC(t, "02:00:5e:20:00:99")
	mp.neighs6[2] = append(mp.neighs6[2], NeighInfo{
		LinkIndex: 2, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE,
		IP: net.ParseIP("fe80::1"), HardwareAddr: nhGwMAC,
	})
	nhProv := &mockNHProvider{
		mockProvider: mp,
		nexthops: map[uint32]struct {
			linkIndex int
			gw        net.IP
		}{
			2665787031: {linkIndex: 2, gw: net.ParseIP("fe80::1")},
		},
	}
	dNH := NewDiscovererWithDeps(nhProv, &mockProber{})
	snapNH, err := dNH.Discover(context.Background(), Options{Mode: "ipv6"})
	if err != nil {
		t.Fatalf("Discover with NexthopResolver failed: %v", err)
	}
	if snapNH.IPv6.GatewayIP != netip.MustParseAddr("fe80::1") || snapNH.IPv6.GatewayMAC.String() != nhGwMAC.String() {
		t.Errorf("expected metric-100 resolved nhid gateway fe80::1 (%s), got %s (%s)",
			nhGwMAC, snapNH.IPv6.GatewayIP, snapNH.IPv6.GatewayMAC)
	}

	// Subtest 3: RouteList has ONLY an nhid nil-Gw route (no metric-1024 fallback); RouteGetter resolves via kernel FIB.
	mpOnlyNH := newMockProvider()
	mpOnlyNH.links[2] = mp.links[2]
	mpOnlyNH.routes6 = []RouteInfo{
		{LinkIndex: 0, Dst: zeroV6, Gw: nil, NexthopID: 2665787031, Priority: 100},
	}
	mpOnlyNH.addrs6[2] = mp.addrs6[2]
	mpOnlyNH.neighs6[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: net.ParseIP("fe80::2:ff:fe00:1"), HardwareAddr: gwMAC},
	}
	rgProv := &mockNHProvider{
		mockProvider: mpOnlyNH,
		routeGetResp: map[string][]RouteInfo{
			"*": {{LinkIndex: 2, Gw: net.ParseIP("fe80::2:ff:fe00:1"), Priority: 100}},
		},
	}
	dRG := NewDiscovererWithDeps(rgProv, &mockProber{})
	snapRG, err := dRG.Discover(context.Background(), Options{Mode: "ipv6"})
	if err != nil {
		t.Fatalf("Discover with RouteGetter fallback failed: %v", err)
	}
	if snapRG.IPv6.GatewayIP != netip.MustParseAddr("fe80::2:ff:fe00:1") || snapRG.IPv6.InterfaceName != "eth0" {
		t.Errorf("unexpected RouteGetter fallback result: %+v", snapRG.IPv6)
	}
}

func TestDiscoverIR02SplitNICAndSlash128WithRAMTUMismatch(t *testing.T) {
	// Simulates Ubuntu 24.04 Iran relay host:
	// - Split-NIC dual-stack: ens192 for IPv4, ens224 for IPv6
	// - ens224 has /128 IPv6 host address (rotation infeasible), link MTU 1500, RA route MTU 8900.
	mp := newMockProvider()
	mp.links[2] = LinkInfo{
		Index:        2,
		Name:         "ens192",
		MTU:          1500,
		HardwareAddr: mustMAC(t, "02:00:5e:10:00:11"),
	}
	mp.links[3] = LinkInfo{
		Index:        3,
		Name:         "ens224",
		MTU:          1500,
		HardwareAddr: mustMAC(t, "02:00:5e:10:00:12"),
	}

	_, zeroV4, _ := net.ParseCIDR("0.0.0.0/0")
	_, zeroV6, _ := net.ParseCIDR("::/0")

	mp.routes4 = []RouteInfo{
		{LinkIndex: 2, Dst: zeroV4, Gw: net.ParseIP("198.51.100.1"), Priority: 100},
	}
	mp.routes6 = []RouteInfo{
		{LinkIndex: 3, Dst: zeroV6, Gw: net.ParseIP("fe80::1:ff:fe00:1"), MTU: 8900, Priority: 100},
	}

	mp.addrs4[2] = []AddrInfo{
		{IP: net.ParseIP("198.51.100.29"), PrefixLen: 24, Flags: unix.IFA_F_PERMANENT},
	}
	mp.addrs6[3] = []AddrInfo{
		{IP: net.ParseIP("2001:db8:100::641"), PrefixLen: 128, Flags: unix.IFA_F_PERMANENT},
	}

	gwMAC := mustMAC(t, "02:00:5e:10:00:01")
	mp.neighs4[2] = []NeighInfo{
		{LinkIndex: 2, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: net.ParseIP("198.51.100.1"), HardwareAddr: gwMAC},
	}
	mp.neighs6[3] = []NeighInfo{
		{LinkIndex: 3, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: net.ParseIP("fe80::1:ff:fe00:1"), HardwareAddr: gwMAC},
	}

	d := NewDiscovererWithDeps(mp, &mockProber{})
	snap, err := d.Discover(context.Background(), Options{Mode: "dual"})
	if err != nil {
		t.Fatalf("Discover failed on ir02 split-NIC: %v", err)
	}
	if snap.IPv4 == nil || snap.IPv6 == nil {
		t.Fatalf("expected both IPv4 and IPv6 families, got v4=%v v6=%v", snap.IPv4, snap.IPv6)
	}
	if snap.IPv4.InterfaceName != "ens192" || snap.IPv6.InterfaceName != "ens224" {
		t.Errorf("expected split NICs ens192/ens224, got %s/%s", snap.IPv4.InterfaceName, snap.IPv6.InterfaceName)
	}
	if snap.IPv6.PrefixLen != 128 || snap.IPv6.SupportsIPv6Rotation() {
		t.Errorf("expected /128 without rotation support, got PrefixLen=%d rot=%v",
			snap.IPv6.PrefixLen, snap.IPv6.SupportsIPv6Rotation())
	}
	if snap.IPv6.MTU != 1500 || snap.IPv6.RouteMTU != 8900 {
		t.Errorf("expected link MTU=1500 and RA RouteMTU=8900, got MTU=%d RouteMTU=%d",
			snap.IPv6.MTU, snap.IPv6.RouteMTU)
	}
}
