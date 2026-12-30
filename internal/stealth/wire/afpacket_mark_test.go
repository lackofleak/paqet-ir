package wire

import (
	"testing"

	"paqet/internal/stealth/ebpf"
)

func TestTunnelSocketMarkMatchesEBPFDefault(t *testing.T) {
	if TunnelSocketMark != 0x50514554 {
		t.Fatalf("TunnelSocketMark = 0x%x, want 0x50514554 (\"PQET\")", TunnelSocketMark)
	}
	if TunnelSocketMark != ebpf.DefaultTunnelSocketMark {
		t.Fatalf("TunnelSocketMark (0x%x) != ebpf.DefaultTunnelSocketMark (0x%x)", TunnelSocketMark, ebpf.DefaultTunnelSocketMark)
	}
}
