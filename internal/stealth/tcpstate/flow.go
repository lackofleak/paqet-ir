package tcpstate

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

// FlowKey uniquely identifies a 4-tuple TCP connection using canonical netip.AddrPort
// values (with IPv4-in-IPv6 addresses unmapped so v4/v4-in-v6 mismatches are impossible).
type FlowKey struct {
	Local  netip.AddrPort
	Remote netip.AddrPort
}

// NewFlowKey constructs a canonical FlowKey with unmapped IP addresses.
func NewFlowKey(local, remote netip.AddrPort) FlowKey {
	return FlowKey{
		Local:  canonicalAddrPort(local),
		Remote: canonicalAddrPort(remote),
	}
}

// FlowKeyFromUDPAddr constructs a canonical FlowKey from local AddrPort and a remote net.Addr.
func FlowKeyFromAddr(local netip.AddrPort, remote net.Addr) (FlowKey, error) {
	remAP, err := AddrPortFromNetAddr(remote)
	if err != nil {
		return FlowKey{}, err
	}
	return NewFlowKey(local, remAP), nil
}

// AddrPortFromNetAddr converts *net.UDPAddr or *net.TCPAddr to a canonical netip.AddrPort.
func AddrPortFromNetAddr(a net.Addr) (netip.AddrPort, error) {
	switch v := a.(type) {
	case *net.UDPAddr:
		if v == nil {
			return netip.AddrPort{}, fmt.Errorf("tcpstate: nil UDPAddr")
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.AddrPort{}, fmt.Errorf("tcpstate: invalid IP %v", v.IP)
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(v.Port)), nil
	case *net.TCPAddr:
		if v == nil {
			return netip.AddrPort{}, fmt.Errorf("tcpstate: nil TCPAddr")
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.AddrPort{}, fmt.Errorf("tcpstate: invalid IP %v", v.IP)
		}
		return netip.AddrPortFrom(ip.Unmap(), uint16(v.Port)), nil
	default:
		if a == nil {
			return netip.AddrPort{}, fmt.Errorf("tcpstate: nil net.Addr")
		}
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("tcpstate: unsupported net.Addr %q: %w", a.String(), err)
		}
		return canonicalAddrPort(ap), nil
	}
}

func canonicalAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return ap
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// IsValid reports whether both endpoints of the FlowKey are valid and share an address family.
func (k FlowKey) IsValid() bool {
	if !k.Local.IsValid() || !k.Remote.IsValid() {
		return false
	}
	return k.Local.Addr().Is6() == k.Remote.Addr().Is6()
}

// IsIPv6 reports whether this flow uses native IPv6.
func (k FlowKey) IsIPv6() bool {
	return k.Remote.Addr().Unmap().Is6()
}

// Reverse returns the peer's perspective of the same 4-tuple.
func (k FlowKey) Reverse() FlowKey {
	return FlowKey{Local: k.Remote, Remote: k.Local}
}

// LocalUDPAddr returns the local endpoint as a *net.UDPAddr (compatible with kcp-go net.PacketConn).
func (k FlowKey) LocalUDPAddr() *net.UDPAddr {
	return net.UDPAddrFromAddrPort(k.Local)
}

// RemoteUDPAddr returns the remote endpoint as a *net.UDPAddr (compatible with kcp-go net.PacketConn).
func (k FlowKey) RemoteUDPAddr() *net.UDPAddr {
	return net.UDPAddrFromAddrPort(k.Remote)
}

// LocalTCPAddr returns the local endpoint as a *net.TCPAddr.
func (k FlowKey) LocalTCPAddr() *net.TCPAddr {
	return net.TCPAddrFromAddrPort(k.Local)
}

// RemoteTCPAddr returns the remote endpoint as a *net.TCPAddr.
func (k FlowKey) RemoteTCPAddr() *net.TCPAddr {
	return net.TCPAddrFromAddrPort(k.Remote)
}

// String formats the FlowKey for logging.
func (k FlowKey) String() string {
	return fmt.Sprintf("%s<->%s", k.Local.String(), k.Remote.String())
}

// DeriveIPv6FlowLabel deterministically computes a non-zero 20-bit IPv6 FlowLabel
// for a 4-tuple, matching Linux net.ipv6.auto_flowlabels=1 semantics.
func DeriveIPv6FlowLabel(k FlowKey) uint32 {
	k = NewFlowKey(k.Local, k.Remote)
	h := sha256.New()
	h.Write([]byte("paqet-ir-v1-flowlabel"))
	if k.Local.IsValid() {
		b := k.Local.Addr().As16()
		h.Write(b[:])
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], k.Local.Port())
		h.Write(p[:])
	}
	if k.Remote.IsValid() {
		b := k.Remote.Addr().As16()
		h.Write(b[:])
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], k.Remote.Port())
		h.Write(p[:])
	}
	sum := h.Sum(nil)
	label := binary.BigEndian.Uint32(sum[0:4]) & 0x000FFFFF
	if label == 0 {
		label = 1
	}
	return label
}
