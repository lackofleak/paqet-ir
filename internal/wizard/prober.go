//go:build linux

package wizard

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"paqet/internal/irconfig"
	"paqet/internal/netdisc"
)

// OccupiedPort represents an active local TCP or UDP listening/bound socket on the host.
type OccupiedPort struct {
	Protocol string     // "tcp" or "udp"
	Addr     netip.Addr // Local bound address (e.g. 0.0.0.0, ::, 127.0.0.1, or public IP)
	Port     uint16
}

// String returns a human-readable socket description such as "0.0.0.0:443/tcp".
func (o OccupiedPort) String() string {
	if o.Addr.IsValid() {
		return fmt.Sprintf("%s/%s", netip.AddrPortFrom(o.Addr, o.Port).String(), o.Protocol)
	}
	return fmt.Sprintf(":%d/%s", o.Port, o.Protocol)
}

// DiscoveredCert represents a TLS certificate and private key pair discovered on disk
// (for example, inside Caddy's ACME certificate storage).
type DiscoveredCert struct {
	Domain   string
	CertPath string
	KeyPath  string
	Source   string
}

// SystemProber abstracts host network discovery, listening socket scanning,
// Caddy ACME certificate discovery, and local file readability checks.
type SystemProber interface {
	DiscoverNetwork(ctx context.Context) (netdisc.LinkSnapshot, error)
	ScanOccupiedPorts(ctx context.Context) ([]OccupiedPort, error)
	DiscoverCaddyCerts(ctx context.Context) ([]DiscoveredCert, error)
	FileReadable(path string) error
}

// liveSystemProber is the default Linux implementation of SystemProber.
// It uses internal/netdisc and /proc/net/* with zero external binary dependencies.
type liveSystemProber struct {
	discoverer *netdisc.Discoverer
	procNetDir string
	caddyDirs  []string
}

// NewSystemProber creates the default live Linux SystemProber.
func NewSystemProber() SystemProber {
	return &liveSystemProber{
		discoverer: netdisc.NewDiscoverer(),
		procNetDir: "/proc/net",
		caddyDirs:  defaultCaddyCertDirs(),
	}
}

func (p *liveSystemProber) DiscoverNetwork(ctx context.Context) (netdisc.LinkSnapshot, error) {
	if p.discoverer == nil {
		p.discoverer = netdisc.NewDiscoverer()
	}
	return p.discoverer.Discover(ctx, netdisc.Options{
		Interface: irconfig.AutoValue,
		Mode:      irconfig.ModeDual,
		LocalIPv4: irconfig.AutoValue,
		LocalIPv6: irconfig.AutoValue,
	})
}

func (p *liveSystemProber) ScanOccupiedPorts(ctx context.Context) ([]OccupiedPort, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ScanProcNetDir(p.procNetDir)
}

func (p *liveSystemProber) DiscoverCaddyCerts(ctx context.Context) ([]DiscoveredCert, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ScanCaddyCertDirs(p.caddyDirs), nil
}

func (p *liveSystemProber) FileReadable(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return errors.New("file path is empty")
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%q is a directory, expected a file", trimmed)
	}
	f, err := os.Open(trimmed)
	if err != nil {
		return err
	}
	return f.Close()
}

// ScanProcNetDir parses Linux /proc/net/{tcp,tcp6,udp,udp6} tables from dir
// to enumerate all active listening TCP sockets and bound UDP sockets.
func ScanProcNetDir(dir string) ([]OccupiedPort, error) {
	type tableSpec struct {
		file  string
		proto string
		ipv6  bool
	}
	specs := []tableSpec{
		{file: "tcp", proto: irconfig.ProtoTCP, ipv6: false},
		{file: "tcp6", proto: irconfig.ProtoTCP, ipv6: true},
		{file: "udp", proto: irconfig.ProtoUDP, ipv6: false},
		{file: "udp6", proto: irconfig.ProtoUDP, ipv6: true},
	}

	var all []OccupiedPort
	var readAny bool
	var firstErr error

	for _, s := range specs {
		fullPath := filepath.Join(dir, s.file)
		f, err := os.Open(fullPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		readAny = true
		ports, parseErr := parseProcNet(f, s.proto, s.ipv6)
		_ = f.Close()
		if parseErr != nil && firstErr == nil {
			firstErr = parseErr
		}
		all = append(all, ports...)
	}

	if !readAny && firstErr != nil {
		return nil, firstErr
	}
	return dedupeOccupiedPorts(all), nil
}

// parseProcNet parses a single /proc/net/{tcp,tcp6,udp,udp6} stream.
// For TCP, only TCP_LISTEN (0A) sockets are returned.
// For UDP, only bound unconnected (07) sockets with a non-zero local port are returned.
func parseProcNet(r io.Reader, proto string, ipv6 bool) ([]OccupiedPort, error) {
	const (
		tcpListenState = "0A"
		udpBoundState  = "07"
	)

	var out []OccupiedPort
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || lineNo == 1 && strings.HasPrefix(line, "sl") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		state := strings.ToUpper(fields[3])
		if proto == irconfig.ProtoTCP && state != tcpListenState {
			continue
		}
		if proto == irconfig.ProtoUDP && state != udpBoundState {
			continue
		}

		addr, port, ok := parseProcLocalAddr(fields[1], ipv6)
		if !ok || port == 0 {
			continue
		}
		out = append(out, OccupiedPort{
			Protocol: proto,
			Addr:     addr,
			Port:     port,
		})
	}
	if err := sc.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func parseProcLocalAddr(raw string, ipv6 bool) (netip.Addr, uint16, bool) {
	ipHex, portHex, ok := strings.Cut(raw, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}

	if !ipv6 {
		if len(ipHex) != 8 {
			return netip.Addr{}, 0, false
		}
		v, err := strconv.ParseUint(ipHex, 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), uint16(portVal), true
	}

	if len(ipHex) != 32 {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		word, err := strconv.ParseUint(ipHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(word))
	}
	addr := netip.AddrFrom16(b).Unmap()
	return addr, uint16(portVal), true
}

func dedupeOccupiedPorts(in []OccupiedPort) []OccupiedPort {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[OccupiedPort]struct{}, len(in))
	out := make([]OccupiedPort, 0, len(in))
	for _, p := range in {
		if p.Addr.IsValid() {
			p.Addr = p.Addr.Unmap()
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Addr.String() < out[j].Addr.String()
	})
	return out
}

// findTunnelPortConflicts returns any occupied TCP listeners using port
// (covering wildcard, public, and loopback listeners).
func findTunnelPortConflicts(occupied []OccupiedPort, port uint16) []OccupiedPort {
	var conflicts []OccupiedPort
	for _, o := range occupied {
		if o.Protocol == irconfig.ProtoTCP && o.Port == port {
			conflicts = append(conflicts, o)
		}
	}
	return conflicts
}

// findEndpointConflicts returns occupied listeners that conflict with binding target
// on the given protocol ("tcp" or "udp").
func findEndpointConflicts(occupied []OccupiedPort, proto string, target netip.AddrPort) []OccupiedPort {
	targetAddr := target.Addr().Unmap()
	var conflicts []OccupiedPort
	for _, o := range occupied {
		if o.Protocol != proto || o.Port != target.Port() {
			continue
		}
		oAddr := o.Addr.Unmap()
		if !oAddr.IsValid() {
			conflicts = append(conflicts, o)
			continue
		}
		// Unspecified IPv6 "::" typically binds dual-stack on Linux (IPV6_V6ONLY=0),
		// so it collides with both IPv4 and IPv6 endpoints on the same port.
		if oAddr.IsUnspecified() {
			if oAddr.Is6() || targetAddr.Is4() {
				conflicts = append(conflicts, o)
			}
			continue
		}
		if oAddr == targetAddr {
			conflicts = append(conflicts, o)
		}
	}
	return conflicts
}

func defaultCaddyCertDirs() []string {
	candidates := []string{
		"/var/lib/caddy/.local/share/caddy/certificates",
		"/root/.local/share/caddy/certificates",
		"/etc/caddy/certificates",
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "caddy", "certificates"))
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "share", "caddy", "certificates"))
	}
	seen := make(map[string]struct{}, len(candidates))
	var out []string
	for _, d := range candidates {
		clean := filepath.Clean(d)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

// ScanCaddyCertDirs scans the provided Caddy ACME certificate root directories for
// matching (<domain>.crt/.pem, <domain>.key) pairs. Missing or unreadable directories
// are skipped gracefully.
func ScanCaddyCertDirs(roots []string) []DiscoveredCert {
	type certKey struct {
		domain string
		dir    string
	}
	found := make(map[certKey]DiscoveredCert)

	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		rootClean := filepath.Clean(root)
		_ = filepath.WalkDir(rootClean, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			rel, err := filepath.Rel(rootClean, path)
			if err != nil {
				return nil
			}
			depth := 0
			if rel != "." {
				depth = strings.Count(rel, string(filepath.Separator)) + 1
			}
			if d.IsDir() {
				if depth > 4 {
					return filepath.SkipDir
				}
				return nil
			}

			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext != ".crt" && ext != ".pem" {
				return nil
			}
			domain := strings.TrimSuffix(d.Name(), filepath.Ext(d.Name()))
			if err := validateSNI(domain); err != nil {
				return nil
			}

			dir := filepath.Dir(path)
			keyPath := filepath.Join(dir, domain+".key")
			keyInfo, err := os.Stat(keyPath)
			if err != nil || keyInfo.IsDir() {
				return nil
			}

			ck := certKey{domain: strings.ToLower(domain), dir: dir}
			// Prefer .crt over .pem if both exist in the same directory.
			if existing, exists := found[ck]; exists && strings.HasSuffix(strings.ToLower(existing.CertPath), ".crt") {
				return nil
			}
			found[ck] = DiscoveredCert{
				Domain:   domain,
				CertPath: path,
				KeyPath:  keyPath,
				Source:   "caddy",
			}
			return nil
		})
	}

	out := make([]DiscoveredCert, 0, len(found))
	for _, c := range found {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].CertPath < out[j].CertPath
	})
	return out
}
