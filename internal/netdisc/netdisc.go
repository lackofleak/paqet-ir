//go:build linux

package netdisc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	AutoValue            = "auto"
	DefaultProbeRetries  = 4
	DefaultProbeInterval = 150 * time.Millisecond
	DefaultProbeTimeout  = 400 * time.Millisecond
	DefaultWatchInterval = 15 * time.Second
)

// Provider abstracts Linux netlink queries so discovery and watcher logic can be
// unit-tested deterministically without root privileges or live kernel mutations.
type Provider interface {
	LinkByName(name string) (LinkInfo, error)
	LinkByIndex(index int) (LinkInfo, error)
	RouteList(linkIndex int, family int) ([]RouteInfo, error)
	AddrList(linkIndex int, family int) ([]AddrInfo, error)
	NeighList(linkIndex int, family int) ([]NeighInfo, error)
}

// NeighborProber triggers kernel ARP/NDP resolution for a missing, STALE, or FAILED gateway.
type NeighborProber interface {
	Probe(ctx context.Context, ifaceName string, gatewayIP netip.Addr, peerIP netip.Addr) error
}

// NexthopResolver is an optional Provider extension that resolves a Linux netlink
// nexthop object ID (RTA_NH_ID, e.g., Ubuntu 26.04 / kernel 7.0 IPv6 default routes)
// into a concrete outgoing LinkIndex and next-hop gateway IP.
type NexthopResolver interface {
	ResolveNexthop(nhid uint32, family int) (linkIndex int, gw net.IP, err error)
}

// RouteGetter is an optional Provider extension equivalent to `ip route get <dst>`,
// used as a fallback when RouteList only returns nhid-backed default routes without
// inline gateway fields.
type RouteGetter interface {
	RouteGet(dst net.IP) ([]RouteInfo, error)
}

// LinkInfo represents a minimal Linux network interface snapshot.
type LinkInfo struct {
	Index        int
	Name         string
	MTU          int
	HardwareAddr net.HardwareAddr
	Flags        net.Flags
}

// RouteInfo represents a Linux routing table entry relevant to default-route selection.
type RouteInfo struct {
	LinkIndex int
	Dst       *net.IPNet // nil or 0.0.0.0/0 or ::/0 indicates a default route
	Gw        net.IP
	NexthopID uint32 // Linux RTA_NH_ID nexthop object ID (may be set when Gw is nil)
	MTU       int    // Optional route-advertised MTU (e.g., IPv6 RA mtu 8900)
	Priority  int
	Table     int
}

// AddrInfo represents an IP address assigned to a Linux interface.
type AddrInfo struct {
	IP          net.IP
	PrefixLen   int // Network prefix length (e.g., 24, 64, 128); 0 if unknown
	Flags       int
	PreferedLft int
}

// NeighInfo represents an ARP (IPv4) or NDP (IPv6) neighbor table entry.
type NeighInfo struct {
	LinkIndex    int
	Family       int
	State        int
	IP           net.IP
	HardwareAddr net.HardwareAddr
}

// FamilyInfo holds the resolved L2/L3 network tuple for a single address family (IPv4 or IPv6).
type FamilyInfo struct {
	InterfaceName  string
	InterfaceIndex int
	MTU            int // Actual NIC link MTU (link.Attrs().MTU)
	RouteMTU       int // Route-advertised MTU if present (e.g., IPv6 RA MTU)
	LocalMAC       net.HardwareAddr
	LocalIP        netip.Addr
	PrefixLen      int // Prefix length of LocalIP (e.g., 64 vs 128 for IPv6)
	GatewayIP      netip.Addr
	GatewayMAC     net.HardwareAddr
	NeighborState  int
}

// LocalPrefix returns the masked network prefix for LocalIP when PrefixLen is valid.
func (f *FamilyInfo) LocalPrefix() (netip.Prefix, bool) {
	if f == nil || !f.LocalIP.IsValid() || f.PrefixLen <= 0 {
		return netip.Prefix{}, false
	}
	if f.LocalIP.Is4() && f.PrefixLen > 32 {
		return netip.Prefix{}, false
	}
	if f.LocalIP.Is6() && f.PrefixLen > 128 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(f.LocalIP, f.PrefixLen).Masked(), true
}

// SupportsIPv6Rotation reports whether this family has a routed IPv6 prefix (/64 or broader)
// suitable for IPv6 source address rotation (false for single-host /128 assignments).
func (f *FamilyInfo) SupportsIPv6Rotation() bool {
	return f != nil && f.LocalIP.Is6() && f.PrefixLen > 0 && f.PrefixLen <= 64
}

// Equal reports whether two FamilyInfo snapshots have identical routing/MAC topology.
func (f *FamilyInfo) Equal(other *FamilyInfo) bool {
	if f == nil && other == nil {
		return true
	}
	if f == nil || other == nil {
		return false
	}
	return f.InterfaceName == other.InterfaceName &&
		f.InterfaceIndex == other.InterfaceIndex &&
		bytes.Equal(f.LocalMAC, other.LocalMAC) &&
		f.LocalIP == other.LocalIP &&
		f.GatewayIP == other.GatewayIP &&
		bytes.Equal(f.GatewayMAC, other.GatewayMAC)
}

// Clone returns a deep copy of FamilyInfo.
func (f *FamilyInfo) Clone() *FamilyInfo {
	if f == nil {
		return nil
	}
	cp := *f
	cp.LocalMAC = bytes.Clone(f.LocalMAC)
	cp.GatewayMAC = bytes.Clone(f.GatewayMAC)
	return &cp
}

// LinkSnapshot represents the resolved network state for IPv4 and/or IPv6 at a point in time.
type LinkSnapshot struct {
	Timestamp      time.Time
	InterfaceName  string
	InterfaceIndex int
	LocalMAC       net.HardwareAddr
	IPv4           *FamilyInfo
	IPv6           *FamilyInfo
}

// Equal reports whether two LinkSnapshots represent the same L2/L3 topology (ignoring Timestamp and NeighborState).
func (s LinkSnapshot) Equal(other LinkSnapshot) bool {
	return s.InterfaceName == other.InterfaceName &&
		s.InterfaceIndex == other.InterfaceIndex &&
		bytes.Equal(s.LocalMAC, other.LocalMAC) &&
		s.IPv4.Equal(other.IPv4) &&
		s.IPv6.Equal(other.IPv6)
}

// Clone returns a deep copy of LinkSnapshot.
func (s LinkSnapshot) Clone() LinkSnapshot {
	return LinkSnapshot{
		Timestamp:      s.Timestamp,
		InterfaceName:  s.InterfaceName,
		InterfaceIndex: s.InterfaceIndex,
		LocalMAC:       bytes.Clone(s.LocalMAC),
		IPv4:           s.IPv4.Clone(),
		IPv6:           s.IPv6.Clone(),
	}
}

// Options configures auto-discovery behavior.
type Options struct {
	Interface     string        // "" or "auto" to auto-detect via default route, or explicit NIC name
	Mode          string        // "dual", "ipv4", or "ipv6" (defaults to "dual")
	LocalIPv4     string        // "" or "auto" or explicit IPv4
	LocalIPv6     string        // "" or "auto" or explicit IPv6
	PeerIPv4      string        // Optional peer IPv4 (fallback probe target)
	PeerIPv6      string        // Optional peer IPv6 (fallback probe target)
	ProbeRetries  int           // Bounded retries after active neighbor probe (default 4)
	ProbeInterval time.Duration // Delay between netlink re-queries during probe (default 150ms)
	ProbeTimeout  time.Duration // Per-probe write deadline (default 400ms)
}

// Discoverer resolves Linux default routes, local IPs, and gateway MACs without static MAC config.
type Discoverer struct {
	provider Provider
	prober   NeighborProber
	now      func() time.Time
}

// NewDiscoverer constructs a Discoverer backed by live Linux netlink and UDP neighbor probing.
func NewDiscoverer() *Discoverer {
	return &Discoverer{
		provider: &netlinkProvider{},
		prober:   &udpNeighborProber{},
		now:      time.Now,
	}
}

// NewDiscovererWithDeps constructs a Discoverer with injected dependencies (for testing).
func NewDiscovererWithDeps(provider Provider, prober NeighborProber) *Discoverer {
	if provider == nil {
		provider = &netlinkProvider{}
	}
	if prober == nil {
		prober = &udpNeighborProber{}
	}
	return &Discoverer{
		provider: provider,
		prober:   prober,
		now:      time.Now,
	}
}

// Discover resolves IPv4 and/or IPv6 routes, local addresses, and gateway MAC addresses.
func (d *Discoverer) Discover(ctx context.Context, opts Options) (LinkSnapshot, error) {
	mode := strings.TrimSpace(opts.Mode)
	if mode == "" {
		mode = "dual"
	}
	wantV4 := mode == "dual" || mode == "ipv4"
	wantV6 := mode == "dual" || mode == "ipv6"
	if !wantV4 && !wantV6 {
		return LinkSnapshot{}, fmt.Errorf("netdisc: unsupported mode %q", opts.Mode)
	}

	if opts.ProbeRetries <= 0 {
		opts.ProbeRetries = DefaultProbeRetries
	}
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = DefaultProbeInterval
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = DefaultProbeTimeout
	}

	var explicitLink *LinkInfo
	iface := strings.TrimSpace(opts.Interface)
	if iface != "" && iface != AutoValue {
		li, err := d.provider.LinkByName(iface)
		if err != nil {
			return LinkSnapshot{}, fmt.Errorf("netdisc: interface %q: %w", iface, err)
		}
		explicitLink = &li
	}

	snap := LinkSnapshot{
		Timestamp: d.now(),
	}

	var v4Err, v6Err error
	if wantV4 {
		peer4, _ := parseOptionalAddr(opts.PeerIPv4)
		snap.IPv4, v4Err = d.discoverFamily(ctx, unix.AF_INET, explicitLink, opts.LocalIPv4, peer4, opts)
	}
	if wantV6 {
		peer6, _ := parseOptionalAddr(opts.PeerIPv6)
		snap.IPv6, v6Err = d.discoverFamily(ctx, unix.AF_INET6, explicitLink, opts.LocalIPv6, peer6, opts)
	}

	switch mode {
	case "ipv4":
		if v4Err != nil {
			return LinkSnapshot{}, v4Err
		}
	case "ipv6":
		if v6Err != nil {
			return LinkSnapshot{}, v6Err
		}
	case "dual":
		if v4Err != nil && v6Err != nil {
			return LinkSnapshot{}, fmt.Errorf("netdisc: dual-stack discovery failed: ipv4=(%v); ipv6=(%v)", v4Err, v6Err)
		}
		// In dual mode, if either family fails (e.g., temporary IPv6 BGP blackout),
		// succeed with the healthy family so failover can keep operating.
	}

	// Populate primary interface metadata from explicit link or resolved family.
	switch {
	case explicitLink != nil:
		snap.InterfaceName = explicitLink.Name
		snap.InterfaceIndex = explicitLink.Index
		snap.LocalMAC = bytes.Clone(explicitLink.HardwareAddr)
	case snap.IPv4 != nil:
		snap.InterfaceName = snap.IPv4.InterfaceName
		snap.InterfaceIndex = snap.IPv4.InterfaceIndex
		snap.LocalMAC = bytes.Clone(snap.IPv4.LocalMAC)
	case snap.IPv6 != nil:
		snap.InterfaceName = snap.IPv6.InterfaceName
		snap.InterfaceIndex = snap.IPv6.InterfaceIndex
		snap.LocalMAC = bytes.Clone(snap.IPv6.LocalMAC)
	}

	return snap, nil
}

func (d *Discoverer) discoverFamily(
	ctx context.Context,
	family int,
	explicitLink *LinkInfo,
	localOverride string,
	peerIP netip.Addr,
	opts Options,
) (*FamilyInfo, error) {
	famName := familyName(family)

	linkFilterIdx := 0
	if explicitLink != nil {
		linkFilterIdx = explicitLink.Index
	}

	routes, err := d.provider.RouteList(linkFilterIdx, family)
	if err != nil {
		return nil, fmt.Errorf("netdisc: list %s routes: %w", famName, err)
	}

	defRoute, ok := d.selectDefaultRoute(routes, linkFilterIdx, family, peerIP)
	if !ok {
		return nil, fmt.Errorf("netdisc: no %s default route with gateway found", famName)
	}

	link := LinkInfo{}
	if explicitLink != nil && explicitLink.Index == defRoute.LinkIndex {
		link = *explicitLink
	} else {
		link, err = d.provider.LinkByIndex(defRoute.LinkIndex)
		if err != nil {
			return nil, fmt.Errorf("netdisc: lookup %s route link %d: %w", famName, defRoute.LinkIndex, err)
		}
	}

	gwIP, ok := netIPToAddr(defRoute.Gw)
	if !ok {
		return nil, fmt.Errorf("netdisc: invalid %s default gateway IP %v", famName, defRoute.Gw)
	}

	localIP, prefixLen, err := d.resolveLocalIP(link.Index, family, localOverride)
	if err != nil {
		return nil, err
	}

	gwMAC, state, err := d.resolveGatewayMAC(ctx, link, family, gwIP, peerIP, opts)
	if err != nil {
		return nil, err
	}

	return &FamilyInfo{
		InterfaceName:  link.Name,
		InterfaceIndex: link.Index,
		MTU:            link.MTU,
		RouteMTU:       defRoute.MTU,
		LocalMAC:       bytes.Clone(link.HardwareAddr),
		LocalIP:        localIP,
		PrefixLen:      prefixLen,
		GatewayIP:      gwIP,
		GatewayMAC:     gwMAC,
		NeighborState:  state,
	}, nil
}

func (d *Discoverer) resolveLocalIP(linkIndex, family int, override string) (netip.Addr, int, error) {
	famName := familyName(family)
	trimmed := strings.TrimSpace(override)
	if trimmed != "" && trimmed != AutoValue {
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return netip.Addr{}, 0, fmt.Errorf("netdisc: invalid %s local override %q: %w", famName, trimmed, err)
		}
		addr = addr.Unmap()
		if (family == unix.AF_INET && !addr.Is4()) || (family == unix.AF_INET6 && !addr.Is6()) {
			return netip.Addr{}, 0, fmt.Errorf("netdisc: local override %q does not match %s", trimmed, famName)
		}
		prefixLen := 0
		if addrs, err := d.provider.AddrList(linkIndex, family); err == nil {
			for _, a := range addrs {
				if ip, ok := netIPToAddr(a.IP); ok && ip == addr && a.PrefixLen > 0 {
					prefixLen = a.PrefixLen
					break
				}
			}
		}
		return addr, prefixLen, nil
	}

	addrs, err := d.provider.AddrList(linkIndex, family)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("netdisc: list %s addresses on link %d: %w", famName, linkIndex, err)
	}

	selected, prefixLen, ok := selectLocalAddr(addrs, family)
	if !ok {
		return netip.Addr{}, 0, fmt.Errorf("netdisc: no routable %s address found on link %d", famName, linkIndex)
	}
	return selected, prefixLen, nil
}

func (d *Discoverer) resolveGatewayMAC(
	ctx context.Context,
	link LinkInfo,
	family int,
	gwIP netip.Addr,
	peerIP netip.Addr,
	opts Options,
) (net.HardwareAddr, int, error) {
	famName := familyName(family)

	neighs, err := d.provider.NeighList(link.Index, family)
	if err != nil {
		return nil, 0, fmt.Errorf("netdisc: list %s neighbors on %s: %w", famName, link.Name, err)
	}

	if mac, state, usable := findUsableNeighbor(neighs, link.Index, gwIP); usable {
		return mac, state, nil
	}

	// Neighbor is missing, zero-MAC, STALE, INCOMPLETE, or FAILED:
	// trigger active neighbor probe and re-query with bounded retries.
	for attempt := 0; attempt < opts.ProbeRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, fmt.Errorf("netdisc: %s neighbor probe canceled: %w", famName, err)
		}

		probeCtx, cancel := context.WithTimeout(ctx, opts.ProbeTimeout)
		_ = d.prober.Probe(probeCtx, link.Name, gwIP, peerIP)
		cancel()

		select {
		case <-ctx.Done():
			return nil, 0, fmt.Errorf("netdisc: %s neighbor probe canceled: %w", famName, ctx.Err())
		case <-time.After(opts.ProbeInterval):
		}

		neighs, err = d.provider.NeighList(link.Index, family)
		if err != nil {
			return nil, 0, fmt.Errorf("netdisc: re-query %s neighbors on %s: %w", famName, link.Name, err)
		}
		if mac, state, usable := findUsableNeighbor(neighs, link.Index, gwIP); usable {
			return mac, state, nil
		}
	}

	return nil, 0, fmt.Errorf("netdisc: failed to resolve reachable %s gateway MAC for %s on %s after %d probes",
		famName, gwIP, link.Name, opts.ProbeRetries)
}

// selectDefaultRoute picks the lowest-metric default route with a valid next-hop gateway.
// If a default route has Gw == nil and NexthopID > 0 (e.g., Linux 7.0 nhid routes),
// it attempts NexthopResolver resolution first; if unavailable or unresolvable, it cleanly
// falls back to the lowest-metric default route with a valid inline Gw (e.g., via fe80::...),
// and finally to RouteGetter (`ip route get`) if no inline-Gw default route exists.
func (d *Discoverer) selectDefaultRoute(routes []RouteInfo, linkFilterIdx int, family int, peerIP netip.Addr) (RouteInfo, bool) {
	nhResolver, _ := d.provider.(NexthopResolver)

	var best RouteInfo
	found := false
	bestMetric := math.MaxInt

	for _, r := range routes {
		if !isDefaultDst(r.Dst) {
			continue
		}

		cand := r
		if (len(cand.Gw) == 0 || cand.Gw.IsUnspecified()) && cand.NexthopID > 0 && nhResolver != nil {
			if nhLink, nhGw, err := nhResolver.ResolveNexthop(cand.NexthopID, family); err == nil && len(nhGw) > 0 && !nhGw.IsUnspecified() {
				cand.Gw = nhGw
				if cand.LinkIndex <= 0 && nhLink > 0 {
					cand.LinkIndex = nhLink
				}
			}
		}

		if linkFilterIdx > 0 && cand.LinkIndex != linkFilterIdx {
			continue
		}
		if len(cand.Gw) == 0 || cand.Gw.IsUnspecified() {
			continue
		}
		if cand.LinkIndex <= 0 {
			continue
		}
		if !found || cand.Priority < bestMetric {
			best = cand
			bestMetric = cand.Priority
			found = true
		}
	}
	if found {
		return best, true
	}

	// Fallback for kernels where only nhid-backed default routes exist (no inline Gw in RouteList):
	// query the kernel FIB via RouteGet (`ip route get <probeDst>`).
	if rg, ok := d.provider.(RouteGetter); ok {
		probeDst := routeGetProbeDst(family, peerIP)
		if probeDst != nil {
			if got, err := rg.RouteGet(probeDst); err == nil {
				for _, r := range got {
					if linkFilterIdx > 0 && r.LinkIndex != linkFilterIdx {
						continue
					}
					if r.LinkIndex <= 0 || len(r.Gw) == 0 || r.Gw.IsUnspecified() {
						continue
					}
					return r, true
				}
			}
		}
	}

	return RouteInfo{}, false
}

func routeGetProbeDst(family int, peerIP netip.Addr) net.IP {
	if peerIP.IsValid() {
		if family == unix.AF_INET && peerIP.Is4() {
			return net.IP(peerIP.AsSlice())
		}
		if family == unix.AF_INET6 && peerIP.Is6() {
			return net.IP(peerIP.AsSlice())
		}
	}
	if family == unix.AF_INET6 {
		// RFC 5156 / public global unicast probe target for kernel FIB lookup (no packet sent).
		return net.ParseIP("2001:4860:4860::8888")
	}
	return net.ParseIP("1.1.1.1")
}

func isDefaultDst(dst *net.IPNet) bool {
	if dst == nil {
		return true
	}
	ones, _ := dst.Mask.Size()
	return ones == 0 && (len(dst.IP) == 0 || dst.IP.IsUnspecified())
}

// selectLocalAddr chooses the highest-priority routable unicast address and prefix length for the given family.
func selectLocalAddr(addrs []AddrInfo, family int) (netip.Addr, int, bool) {
	type candidate struct {
		addr      netip.Addr
		prefixLen int
		score     int
	}
	var cands []candidate

	for _, a := range addrs {
		ip, ok := netIPToAddr(a.IP)
		if !ok {
			continue
		}
		if family == unix.AF_INET && !ip.Is4() {
			continue
		}
		if family == unix.AF_INET6 && !ip.Is6() {
			continue
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		// Skip tentative, DAD-failed, deprecated, or temporary privacy addresses.
		if a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_DEPRECATED|unix.IFA_F_TEMPORARY) != 0 {
			continue
		}

		score := 0
		if ip.IsGlobalUnicast() && !ip.IsPrivate() {
			score += 100
		} else if ip.IsPrivate() {
			score += 50
		}
		if a.Flags&unix.IFA_F_PERMANENT != 0 {
			score += 20
		}
		if a.Flags&unix.IFA_F_SECONDARY == 0 {
			score += 10
		}
		cands = append(cands, candidate{addr: ip, prefixLen: a.PrefixLen, score: score})
	}

	if len(cands) == 0 {
		return netip.Addr{}, 0, false
	}

	sort.SliceStable(cands, func(i, j int) bool {
		return cands[i].score > cands[j].score
	})
	return cands[0].addr, cands[0].prefixLen, true
}

// findUsableNeighbor selects a REACHABLE/PERMANENT/DELAY neighbor entry with a valid non-zero MAC.
// Entries in STALE, FAILED, INCOMPLETE, NOARP, or NONE states return usable=false so an active
// neighbor probe is triggered to refresh L2 reachability.
func findUsableNeighbor(neighs []NeighInfo, linkIndex int, gwIP netip.Addr) (net.HardwareAddr, int, bool) {
	var bestMAC net.HardwareAddr
	bestState := 0
	bestRank := -1

	for _, n := range neighs {
		if linkIndex > 0 && n.LinkIndex != linkIndex {
			continue
		}
		ip, ok := netIPToAddr(n.IP)
		if !ok || ip != gwIP {
			continue
		}
		if !isValidMAC(n.HardwareAddr) {
			continue
		}

		rank := usableNeighborRank(n.State)
		if rank < 0 {
			continue
		}
		if rank > bestRank {
			bestRank = rank
			bestState = n.State
			bestMAC = bytes.Clone(n.HardwareAddr)
		}
	}

	if bestRank < 0 {
		return nil, 0, false
	}
	return bestMAC, bestState, true
}

func usableNeighborRank(state int) int {
	switch {
	case state&netlink.NUD_PERMANENT != 0:
		return 3
	case state&netlink.NUD_REACHABLE != 0:
		return 2
	case state&netlink.NUD_DELAY != 0:
		return 1
	default:
		// NUD_STALE, NUD_FAILED, NUD_INCOMPLETE, NUD_PROBE, NUD_NOARP, NUD_NONE -> requires probe/refresh.
		return -1
	}
}

func isValidMAC(mac net.HardwareAddr) bool {
	if len(mac) != 6 {
		return false
	}
	var allZero, allFF = true, true
	for _, b := range mac {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	return !allZero && !allFF
}

func netIPToAddr(ip net.IP) (netip.Addr, bool) {
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	if ip4 := ip.To4(); ip4 != nil {
		a, ok := netip.AddrFromSlice(ip4)
		return a, ok
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func parseOptionalAddr(s string) (netip.Addr, bool) {
	t := strings.TrimSpace(s)
	if t == "" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(t)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func familyName(family int) string {
	if family == unix.AF_INET6 {
		return "IPv6"
	}
	return "IPv4"
}

// Watcher periodically refreshes a LinkSnapshot and emits updates whenever
// the gateway MAC, gateway IP, local IP, or interface topology changes.
type Watcher struct {
	discoverer *Discoverer
	opts       Options
	interval   time.Duration

	mu     sync.RWMutex
	latest LinkSnapshot
	hasVal bool
}

// NewWatcher creates a background topology watcher with the given refresh interval.
func NewWatcher(discoverer *Discoverer, opts Options, interval time.Duration) *Watcher {
	if discoverer == nil {
		discoverer = NewDiscoverer()
	}
	if interval <= 0 {
		interval = DefaultWatchInterval
	}
	return &Watcher{
		discoverer: discoverer,
		opts:       opts,
		interval:   interval,
	}
}

// Start executes an initial discovery (failing fast on error), stores the baseline snapshot,
// and launches a background goroutine that emits updated LinkSnapshots on change.
// The returned channel is closed when ctx is canceled.
func (w *Watcher) Start(ctx context.Context) (<-chan LinkSnapshot, error) {
	initial, err := w.discoverer.Discover(ctx, w.opts)
	if err != nil {
		return nil, err
	}

	w.mu.Lock()
	w.latest = initial.Clone()
	w.hasVal = true
	w.mu.Unlock()

	updates := make(chan LinkSnapshot, 1)

	go func() {
		defer close(updates)
		ticker := time.NewTicker(w.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				next, err := w.discoverer.Discover(ctx, w.opts)
				if err != nil {
					continue
				}

				w.mu.Lock()
				changed := !w.hasVal || !w.latest.Equal(next)
				if changed {
					w.latest = next.Clone()
					w.hasVal = true
				}
				w.mu.Unlock()

				if changed {
					// Non-blocking latest-wins delivery so slow consumers never stall polling.
					select {
					case updates <- next.Clone():
					default:
						select {
						case <-updates:
						default:
						}
						updates <- next.Clone()
					}
				}
			}
		}
	}()

	return updates, nil
}

// Latest returns the most recently discovered LinkSnapshot.
func (w *Watcher) Latest() (LinkSnapshot, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if !w.hasVal {
		return LinkSnapshot{}, false
	}
	return w.latest.Clone(), true
}

// netlinkProvider implements Provider using github.com/vishvananda/netlink.
type netlinkProvider struct{}

func (p *netlinkProvider) LinkByName(name string) (LinkInfo, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return LinkInfo{}, err
	}
	attrs := l.Attrs()
	return LinkInfo{
		Index:        attrs.Index,
		Name:         attrs.Name,
		MTU:          attrs.MTU,
		HardwareAddr: bytes.Clone(attrs.HardwareAddr),
		Flags:        attrs.Flags,
	}, nil
}

func (p *netlinkProvider) LinkByIndex(index int) (LinkInfo, error) {
	l, err := netlink.LinkByIndex(index)
	if err != nil {
		return LinkInfo{}, err
	}
	attrs := l.Attrs()
	return LinkInfo{
		Index:        attrs.Index,
		Name:         attrs.Name,
		MTU:          attrs.MTU,
		HardwareAddr: bytes.Clone(attrs.HardwareAddr),
		Flags:        attrs.Flags,
	}, nil
}

func (p *netlinkProvider) RouteList(linkIndex int, family int) ([]RouteInfo, error) {
	var link netlink.Link
	if linkIndex > 0 {
		var err error
		link, err = netlink.LinkByIndex(linkIndex)
		if err != nil {
			return nil, err
		}
	}
	nlRoutes, err := netlink.RouteList(link, family)
	if err != nil {
		return nil, err
	}
	out := make([]RouteInfo, 0, len(nlRoutes))
	for _, r := range nlRoutes {
		ri := RouteInfo{
			LinkIndex: r.LinkIndex,
			Dst:       r.Dst,
			Gw:        r.Gw,
			MTU:       r.MTU,
			Priority:  r.Priority,
			Table:     r.Table,
		}
		if (len(ri.Gw) == 0 || ri.Gw.IsUnspecified()) && len(r.MultiPath) > 0 {
			for _, nh := range r.MultiPath {
				if nh != nil && len(nh.Gw) > 0 && !nh.Gw.IsUnspecified() {
					ri.Gw = nh.Gw
					if ri.LinkIndex <= 0 && nh.LinkIndex > 0 {
						ri.LinkIndex = nh.LinkIndex
					}
					break
				}
			}
		}
		out = append(out, ri)
	}
	return out, nil
}

func (p *netlinkProvider) RouteGet(dst net.IP) ([]RouteInfo, error) {
	nlRoutes, err := netlink.RouteGet(dst)
	if err != nil {
		return nil, err
	}
	out := make([]RouteInfo, 0, len(nlRoutes))
	for _, r := range nlRoutes {
		out = append(out, RouteInfo{
			LinkIndex: r.LinkIndex,
			Dst:       r.Dst,
			Gw:        r.Gw,
			MTU:       r.MTU,
			Priority:  r.Priority,
			Table:     r.Table,
		})
	}
	return out, nil
}

func (p *netlinkProvider) AddrList(linkIndex int, family int) ([]AddrInfo, error) {
	link, err := netlink.LinkByIndex(linkIndex)
	if err != nil {
		return nil, err
	}
	nlAddrs, err := netlink.AddrList(link, family)
	if err != nil {
		return nil, err
	}
	out := make([]AddrInfo, 0, len(nlAddrs))
	for _, a := range nlAddrs {
		if a.IPNet == nil {
			continue
		}
		ones, _ := a.IPNet.Mask.Size()
		out = append(out, AddrInfo{
			IP:          a.IP,
			PrefixLen:   ones,
			Flags:       a.Flags,
			PreferedLft: a.PreferedLft,
		})
	}
	return out, nil
}

func (p *netlinkProvider) NeighList(linkIndex int, family int) ([]NeighInfo, error) {
	nlNeighs, err := netlink.NeighList(linkIndex, family)
	if err != nil {
		return nil, err
	}
	out := make([]NeighInfo, 0, len(nlNeighs))
	for _, n := range nlNeighs {
		out = append(out, NeighInfo{
			LinkIndex:    n.LinkIndex,
			Family:       n.Family,
			State:        n.State,
			IP:           n.IP,
			HardwareAddr: bytes.Clone(n.HardwareAddr),
		})
	}
	return out, nil
}

// udpNeighborProber triggers kernel ARP/NDP resolution by sending a minimal
// non-blocking 1-byte UDP datagram toward the gateway (with zone for IPv6 link-local)
// or peer IP. The kernel initiates L2 ARP/NDP before transmitting the datagram.
type udpNeighborProber struct{}

func (p *udpNeighborProber) Probe(ctx context.Context, ifaceName string, gatewayIP netip.Addr, peerIP netip.Addr) error {
	target := gatewayIP
	if !target.IsValid() {
		target = peerIP
	}
	if !target.IsValid() {
		return errors.New("netdisc: no valid IP for neighbor probe")
	}

	// Attach interface zone for IPv6 link-local gateways (e.g., fe80::1%eth0).
	if target.Is6() && target.IsLinkLocalUnicast() && ifaceName != "" {
		target = target.WithZone(ifaceName)
	}

	network := "udp4"
	if target.Is6() {
		network = "udp6"
	}

	// Port 9 (RFC 863 discard) is solely used to make the Linux kernel emit an ARP/NDP
	// resolution request for the gateway MAC; no reply from UDP/9 is expected or required.
	addrStr := net.JoinHostPort(target.String(), "9")
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, network, addrStr)
	if err != nil {
		return err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
	}
	_, _ = conn.Write([]byte{0})
	return nil
}
