//go:build !linux

package ebpf

import "errors"

// ErrUnsupportedPlatform is returned when AttachTCX is invoked on a non-Linux OS.
var ErrUnsupportedPlatform = errors.New("ebpf: TCX egress guard is only supported on Linux")

// Guard is a non-Linux stub for the eBPF TCX Egress Zero-RST Guard.
type Guard struct{}

// AttachTCX always returns ErrUnsupportedPlatform on non-Linux operating systems.
func AttachTCX(_ string, _ GuardConfig) (*Guard, error) {
	return nil, ErrUnsupportedPlatform
}

// InterfaceName returns an empty string on non-Linux platforms.
func (*Guard) InterfaceName() string { return "" }

// InterfaceIndex returns 0 on non-Linux platforms.
func (*Guard) InterfaceIndex() int { return 0 }

// InstructionCount returns 0 on non-Linux platforms.
func (*Guard) InstructionCount() int { return 0 }

// Close is a no-op on non-Linux platforms.
func (*Guard) Close() error { return nil }
