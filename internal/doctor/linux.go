//go:build linux

package doctor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"paqet/internal/netdisc"
)

const (
	ethtoolGTSO = 0x0000001e
	ethtoolGGSO = 0x00000023
	ethtoolGGRO = 0x0000002b

	tcpStateListen = "0A"
	udpStateBound  = "07"
)

type ethtoolValue struct {
	cmd  uint32
	data uint32
}

type ifreqEthtool struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	_pad [24 - unsafe.Sizeof(unsafe.Pointer(nil))]byte
}

// linuxSystemInspector implements SystemInspector using live Linux procfs, syscalls,
// netlink/netdisc, and filesystem checks.
type linuxSystemInspector struct {
	discoverer *netdisc.Discoverer
}

// NewLinuxSystemInspector returns the default live Linux SystemInspector.
func NewLinuxSystemInspector() SystemInspector {
	return &linuxSystemInspector{
		discoverer: netdisc.NewDiscoverer(),
	}
}

func (l *linuxSystemInspector) KernelRelease() (string, error) {
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if rel := strings.TrimSpace(string(data)); rel != "" {
			return rel, nil
		}
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", err
	}
	raw := make([]byte, 0, len(uts.Release))
	for _, b := range uts.Release {
		if b == 0 {
			break
		}
		raw = append(raw, byte(b))
	}
	return strings.TrimSpace(string(raw)), nil
}

func (l *linuxSystemInspector) Privileges() (PrivilegesInfo, error) {
	info := PrivilegesInfo{
		EffectiveUID: os.Geteuid(),
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return info, nil
	}
	capEff, ok, parseErr := parseCapEffFromStatus(data)
	if parseErr != nil {
		return info, parseErr
	}
	if ok {
		info.CapEff = capEff
		info.HasCapEff = true
	}
	return info, nil
}

func parseCapEffFromStatus(data []byte) (uint64, bool, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		valStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		v, err := strconv.ParseUint(valStr, 16, 64)
		if err != nil {
			return 0, false, fmt.Errorf("parse CapEff %q: %w", valStr, err)
		}
		return v, true, nil
	}
	return 0, false, scanner.Err()
}

func (l *linuxSystemInspector) CheckLibpcap() (string, error) {
	// 1. Check LD_LIBRARY_PATH and standard multiarch directories.
	var dirs []string
	if ldPath := strings.TrimSpace(os.Getenv("LD_LIBRARY_PATH")); ldPath != "" {
		for _, d := range filepath.SplitList(ldPath) {
			if strings.TrimSpace(d) != "" {
				dirs = append(dirs, d)
			}
		}
	}
	dirs = append(dirs,
		"/lib/x86_64-linux-gnu",
		"/usr/lib/x86_64-linux-gnu",
		"/lib/aarch64-linux-gnu",
		"/usr/lib/aarch64-linux-gnu",
		"/lib64",
		"/usr/lib64",
		"/lib",
		"/usr/lib",
		"/usr/local/lib",
	)

	sonames := []string{"libpcap.so.0.8", "libpcap.so.1", "libpcap.so"}
	for _, dir := range dirs {
		for _, name := range sonames {
			cand := filepath.Join(dir, name)
			if resolved, ok := verifyELFSharedLib(cand); ok {
				return resolved, nil
			}
		}
	}

	// 2. Fallback to ldconfig -p cache inspection.
	for _, bin := range []string{"/sbin/ldconfig", "/usr/sbin/ldconfig", "ldconfig"} {
		path, err := exec.LookPath(bin)
		if err != nil {
			continue
		}
		out, err := exec.Command(path, "-p").Output()
		if err != nil {
			continue
		}
		if libPath, ok := parseLdconfigForLibpcap(out); ok {
			if resolved, valid := verifyELFSharedLib(libPath); valid {
				return resolved, nil
			}
		}
		break
	}

	return "", errors.New("libpcap shared library (libpcap.so.0.8 / libpcap.so.1 / libpcap.so) not found or unreadable")
}

func verifyELFSharedLib(path string) (string, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return "", false
	}
	if magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		return "", false
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, true
	}
	return path, true
}

func parseLdconfigForLibpcap(out []byte) (string, bool) {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.Contains(line, "libpcap.so") {
			continue
		}
		idx := strings.Index(line, "=>")
		if idx < 0 {
			continue
		}
		cand := strings.TrimSpace(line[idx+2:])
		if cand != "" {
			return cand, true
		}
	}
	return "", false
}

func (l *linuxSystemInspector) DiscoverNetwork(ctx context.Context, opts netdisc.Options) (netdisc.LinkSnapshot, error) {
	if l.discoverer == nil {
		l.discoverer = netdisc.NewDiscoverer()
	}
	return l.discoverer.Discover(ctx, opts)
}

func (l *linuxSystemInspector) NICOffloads(iface string) (NICOffloadInfo, error) {
	info := NICOffloadInfo{
		Interface: iface,
		GRO:       "unknown",
		GSO:       "unknown",
		TSO:       "unknown",
	}
	if strings.TrimSpace(iface) == "" {
		return info, errors.New("empty interface name")
	}

	if gro, gso, tso, err := queryEthtoolIoctl(iface); err == nil {
		info.GRO = boolOnOff(gro)
		info.GSO = boolOnOff(gso)
		info.TSO = boolOnOff(tso)
		return info, nil
	}

	// Fallback to `ethtool -k <iface>` if ioctl is unsupported.
	ethtoolPath, err := exec.LookPath("ethtool")
	if err != nil {
		return info, fmt.Errorf("ethtool ioctl failed and ethtool binary not found: %w", err)
	}
	out, err := exec.Command(ethtoolPath, "-k", iface).Output()
	if err != nil {
		return info, err
	}
	return parseEthtoolOutput(iface, out), nil
}

func queryEthtoolIoctl(iface string) (gro, gso, tso bool, err error) {
	if len(iface) >= unix.IFNAMSIZ {
		return false, false, false, fmt.Errorf("interface name %q exceeds IFNAMSIZ", iface)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false, false, false, err
	}
	defer unix.Close(fd)

	query := func(cmd uint32) (bool, error) {
		val := ethtoolValue{cmd: cmd}
		var ifr ifreqEthtool
		copy(ifr.name[:], iface)
		ifr.data = unsafe.Pointer(&val)
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
		if errno != 0 {
			return false, errno
		}
		return val.data != 0, nil
	}

	gro, err = query(ethtoolGGRO)
	if err != nil {
		return false, false, false, err
	}
	gso, err = query(ethtoolGGSO)
	if err != nil {
		return false, false, false, err
	}
	tso, err = query(ethtoolGTSO)
	if err != nil {
		return false, false, false, err
	}
	return gro, gso, tso, nil
}

func parseEthtoolOutput(iface string, out []byte) NICOffloadInfo {
	info := NICOffloadInfo{
		Interface: iface,
		GRO:       "unknown",
		GSO:       "unknown",
		TSO:       "unknown",
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		fields := strings.Fields(strings.TrimSpace(v))
		if len(fields) == 0 {
			continue
		}
		state := strings.ToLower(fields[0])
		switch key {
		case "generic-receive-offload":
			info.GRO = state
		case "generic-segmentation-offload":
			info.GSO = state
		case "tcp-segmentation-offload":
			info.TSO = state
		}
	}
	return info
}

func boolOnOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func (l *linuxSystemInspector) LoadX509KeyPair(certFile, keyFile string) (tls.Certificate, error) {
	return tls.LoadX509KeyPair(certFile, keyFile)
}

func (l *linuxSystemInspector) DialTCP(ctx context.Context, addr string) error {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (l *linuxSystemInspector) ListeningSockets() ([]ListeningSocket, error) {
	type procSpec struct {
		path  string
		proto string
		ipv6  bool
	}
	specs := []procSpec{
		{path: "/proc/net/tcp", proto: "tcp", ipv6: false},
		{path: "/proc/net/tcp6", proto: "tcp", ipv6: true},
		{path: "/proc/net/udp", proto: "udp", ipv6: false},
		{path: "/proc/net/udp6", proto: "udp", ipv6: true},
	}

	var all []ListeningSocket
	var readCount int
	var lastErr error

	for _, sp := range specs {
		data, err := os.ReadFile(sp.path)
		if err != nil {
			// IPv6 proc files may not exist when IPv6 is disabled in kernel.
			if sp.ipv6 && errors.Is(err, os.ErrNotExist) {
				continue
			}
			lastErr = err
			continue
		}
		readCount++
		parsed, err := parseProcNetSockets(sp.proto, sp.ipv6, data)
		if err != nil {
			lastErr = err
			continue
		}
		all = append(all, parsed...)
	}

	if readCount == 0 && lastErr != nil {
		return nil, lastErr
	}
	return all, nil
}

// parseProcNetSockets parses Linux /proc/net/{tcp,tcp6,udp,udp6} tables and returns
// active listening TCP sockets (state 0A) or bound UDP listeners (state 07).
func parseProcNetSockets(proto string, ipv6 bool, data []byte) ([]ListeningSocket, error) {
	var out []ListeningSocket
	scanner := bufio.NewScanner(bytes.NewReader(data))
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		state := strings.ToUpper(fields[3])
		switch proto {
		case "tcp":
			if state != tcpStateListen {
				continue
			}
		case "udp":
			if state != udpStateBound {
				continue
			}
		default:
			continue
		}

		ap, ok := parseProcHexAddrPort(fields[1], ipv6)
		if !ok || ap.Port() == 0 {
			continue
		}
		out = append(out, ListeningSocket{
			Protocol: proto,
			Addr:     ap,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseProcHexAddrPort(raw string, ipv6 bool) (netip.AddrPort, bool) {
	ipHex, portHex, ok := strings.Cut(raw, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}

	if !ipv6 {
		if len(ipHex) != 8 {
			return netip.AddrPort{}, false
		}
		word, err := strconv.ParseUint(ipHex, 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(word))
		return netip.AddrPortFrom(netip.AddrFrom4(b), uint16(portVal)), true
	}

	if len(ipHex) != 32 {
		return netip.AddrPort{}, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		word, err := strconv.ParseUint(ipHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(word))
	}
	addr := netip.AddrFrom16(b).Unmap()
	return netip.AddrPortFrom(addr, uint16(portVal)), true
}

func (l *linuxSystemInspector) Now() time.Time {
	return time.Now()
}
