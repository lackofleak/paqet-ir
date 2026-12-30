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

// CheckAFPacket verifies live Linux AF_PACKET SOCK_RAW + TPACKET_V3 kernel & capability readiness
// (pure-Go raw packet transport requiring zero libpcap/CGo runtime libraries).
func (l *linuxSystemInspector) CheckAFPacket() (string, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("AF_PACKET SOCK_RAW socket failed (CAP_NET_RAW required): %w", err)
	}
	defer unix.Close(fd)

	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err != nil {
		return "", fmt.Errorf("AF_PACKET TPACKET_V3 unsupported by kernel: %w", err)
	}
	return "TPACKET_V3+sendmmsg (pure-Go, zero libpcap)", nil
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
	wantInodes := make(map[uint64]struct{}, len(all))
	for _, s := range all {
		if s.Inode > 0 {
			wantInodes[s.Inode] = struct{}{}
		}
	}
	if len(wantInodes) > 0 {
		owners := resolveSocketOwners("/proc", wantInodes)
		for i := range all {
			if ow, ok := owners[all[i].Inode]; ok {
				all[i].PID = ow.pid
				all[i].Process = ow.process
			}
		}
	}
	return all, nil
}

type socketOwner struct {
	pid     int
	process string
}

// resolveSocketOwners maps Linux procfs socket inodes to owning (pid, process name)
// in pure Go by scanning /proc/<pid>/fd/* symlinks (best-effort; unreadable PIDs skipped).
func resolveSocketOwners(procRoot string, wantInodes map[uint64]struct{}) map[uint64]socketOwner {
	owners := make(map[uint64]socketOwner, len(wantInodes))
	if len(wantInodes) == 0 {
		return owners
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return owners
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join(procRoot, name, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var procName string
		var procLoaded bool
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inodeStr := target[len("socket:[") : len(target)-1]
			inode, err := strconv.ParseUint(inodeStr, 10, 64)
			if err != nil || inode == 0 {
				continue
			}
			if _, wanted := wantInodes[inode]; !wanted {
				continue
			}
			if _, exists := owners[inode]; exists {
				continue
			}
			if !procLoaded {
				procName = readProcProcessName(procRoot, name)
				procLoaded = true
			}
			owners[inode] = socketOwner{pid: pid, process: procName}
			if len(owners) == len(wantInodes) {
				return owners
			}
		}
	}
	return owners
}

func readProcProcessName(procRoot, pidStr string) string {
	var comm string
	if data, err := os.ReadFile(filepath.Join(procRoot, pidStr, "comm")); err == nil {
		comm = strings.TrimSpace(string(data))
	}
	if isPaqetIRProcess(comm) {
		return comm
	}
	if data, err := os.ReadFile(filepath.Join(procRoot, pidStr, "cmdline")); err == nil && len(data) > 0 {
		argv0 := string(bytes.SplitN(data, []byte{0}, 2)[0])
		if base := strings.TrimSpace(filepath.Base(strings.TrimSpace(argv0))); base != "" && base != "." && base != "/" {
			if isPaqetIRProcess(base) || comm == "" {
				return base
			}
		}
	}
	return comm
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
		var inode uint64
		if len(fields) > 9 {
			if v, err := strconv.ParseUint(fields[9], 10, 64); err == nil {
				inode = v
			}
		}
		out = append(out, ListeningSocket{
			Protocol: proto,
			Addr:     ap,
			Inode:    inode,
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
