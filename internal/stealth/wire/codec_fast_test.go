package wire

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"github.com/gopacket/gopacket"

	"paqet/internal/stealth/tcpstate"
)

func TestEncodeSegmentInto_ByteEquivalenceWithGopacket(t *testing.T) {
	srcMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}

	v4Local := netip.MustParseAddrPort("198.51.100.10:51234")
	v4Remote := netip.MustParseAddrPort("203.0.113.20:443")
	v6Local := netip.MustParseAddrPort("[2001:db8:100::1]:54321")
	v6Remote := netip.MustParseAddrPort("[2001:db8:200::2]:443")

	evenPayload := bytes.Repeat([]byte{0x17, 0x03, 0x03, 0xAB, 0xCD, 0xEF}, 200)
	oddPayload := append(bytes.Repeat([]byte{0x5A, 0xA5, 0xFF}, 333), 0x7F) // odd length (1000? 333*3+1=1000, wait: make 999+2=1001)
	oddPayload = append(oddPayload, 0x33)                                     // 1001 bytes (odd)

	cases := []struct {
		name string
		seg  tcpstate.Segment
	}{
		{
			name: "ipv4_syn",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0x1234, IPv4TTL: 64, IPv4DF: true,
				Seq: 0x11223344, Ack: 0, Window: 64240,
				Flags: tcpstate.TCPFlags{SYN: true},
				MSS:   1460, WScale: 7, SACKOK: true, HasTS: true, TSVal: 123456, TSEcr: 0,
			},
		},
		{
			name: "ipv4_syn_ack",
			seg: tcpstate.Segment{
				Local: v4Remote, Remote: v4Local,
				IPv4ID: 0x5678, IPv4TTL: 64, IPv4DF: true,
				Seq: 0xAABBCCDD, Ack: 0x11223345, Window: 64240,
				Flags: tcpstate.TCPFlags{SYN: true, ACK: true},
				MSS:   1460, WScale: 7, SACKOK: true, HasTS: true, TSVal: 654321, TSEcr: 123456,
			},
		},
		{
			name: "ipv4_pure_ack_with_ts",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0x9ABC, IPv4TTL: 64, IPv4DF: true,
				Seq: 0x11223345, Ack: 0xAABBCCDE, Window: 49152,
				Flags: tcpstate.TCPFlags{ACK: true},
				HasTS: true, TSVal: 123490, TSEcr: 654321,
			},
		},
		{
			name: "ipv4_pure_ack_no_ts",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0x0042, IPv4TTL: 64, IPv4DF: false,
				Seq: 0x11223345, Ack: 0xAABBCCDE, Window: 502,
				Flags: tcpstate.TCPFlags{ACK: true},
				HasTS: false,
			},
		},
		{
			name: "ipv4_psh_ack_even_payload",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0xBEEF, IPv4TTL: 64, IPv4DF: true,
				Seq: 0x20001000, Ack: 0x30002000, Window: 49154,
				Flags:   tcpstate.TCPFlags{PSH: true, ACK: true},
				HasTS:   true, TSVal: 999999, TSEcr: 888888,
				Payload: evenPayload,
			},
		},
		{
			name: "ipv4_psh_ack_odd_payload",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0xCAFE, IPv4TTL: 0, IPv4DF: true, // TTL=0 defaults to 64
				Seq: 0x20002000, Ack: 0x30002000, Window: 49155,
				Flags:   tcpstate.TCPFlags{PSH: true, ACK: true},
				HasTS:   true, TSVal: 1000010, TSEcr: 888890,
				Payload: oddPayload,
			},
		},
		{
			name: "ipv4_fin_ack",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0xFFFF, IPv4TTL: 64, IPv4DF: true,
				Seq: 0x20003000, Ack: 0x30002000, Window: 49152,
				Flags: tcpstate.TCPFlags{FIN: true, ACK: true},
				HasTS: true, TSVal: 1000020, TSEcr: 888895,
			},
		},
		{
			name: "ipv4_rst",
			seg: tcpstate.Segment{
				Local: v4Local, Remote: v4Remote,
				IPv4ID: 0x0001, IPv4TTL: 64, IPv4DF: true,
				Seq: 0x20003001, Ack: 0, Window: 0,
				Flags: tcpstate.TCPFlags{RST: true},
				HasTS: true, // RST must omit TCP options!
			},
		},
		{
			name: "ipv6_syn",
			seg: tcpstate.Segment{
				Local: v6Local, Remote: v6Remote,
				IPv6HopLim: 64, IPv6Flow: 0x000ABCDE,
				Seq: 0x55667788, Ack: 0, Window: 64240,
				Flags: tcpstate.TCPFlags{SYN: true},
				MSS:   1440, WScale: 7, SACKOK: true, HasTS: true, TSVal: 777777, TSEcr: 0,
			},
		},
		{
			name: "ipv6_syn_ack_derived_flowlabel",
			seg: tcpstate.Segment{
				Local: v6Remote, Remote: v6Local,
				IPv6HopLim: 0, IPv6Flow: 0, // 0 defaults to HopLim=64 and deterministic DeriveIPv6FlowLabel
				Seq: 0x99887766, Ack: 0x55667789, Window: 64240,
				Flags: tcpstate.TCPFlags{SYN: true, ACK: true},
				MSS:   1440, WScale: 7, SACKOK: true, HasTS: true, TSVal: 888888, TSEcr: 777777,
			},
		},
		{
			name: "ipv6_psh_ack_odd_payload",
			seg: tcpstate.Segment{
				Local: v6Local, Remote: v6Remote,
				IPv6HopLim: 64, IPv6Flow: 0x00012345,
				Seq: 0x55667789, Ack: 0x99887767, Window: 49152,
				Flags:   tcpstate.TCPFlags{PSH: true, ACK: true},
				HasTS:   true, TSVal: 777800, TSEcr: 888888,
				Payload: oddPayload,
			},
		},
		{
			name: "ipv6_ack_no_ts",
			seg: tcpstate.Segment{
				Local: v6Local, Remote: v6Remote,
				IPv6HopLim: 64, IPv6Flow: 0x00054321,
				Seq: 0x55667789, Ack: 0x99887767, Window: 49152,
				Flags: tcpstate.TCPFlags{ACK: true},
				HasTS: false,
			},
		},
		{
			name: "ipv6_fin_ack",
			seg: tcpstate.Segment{
				Local: v6Local, Remote: v6Remote,
				IPv6HopLim: 64, IPv6Flow: 0x00054321,
				Seq: 0x55668000, Ack: 0x99887767, Window: 49152,
				Flags: tcpstate.TCPFlags{FIN: true, ACK: true},
				HasTS: true, TSVal: 777900, TSEcr: 888900,
			},
		},
		{
			name: "ipv6_rst",
			seg: tcpstate.Segment{
				Local: v6Local, Remote: v6Remote,
				IPv6HopLim: 64, IPv6Flow: 0x00054321,
				Seq: 0x55668001, Ack: 0, Window: 0,
				Flags: tcpstate.TCPFlags{RST: true},
				HasTS: true,
			},
		},
	}

	gBuf := gopacket.NewSerializeBuffer()
	gDec := NewSegmentDecoder()
	fastDst := make([]byte, 2048)
	payloadBuf := make([]byte, 2048)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantFrame, err := EncodeEthernetSegment(gBuf, srcMAC, dstMAC, tc.seg)
			if err != nil {
				t.Fatalf("EncodeEthernetSegment: %v", err)
			}
			// Copy wantFrame because gBuf will be reused on next iteration.
			want := append([]byte(nil), wantFrame...)

			got, err := EncodeSegmentInto(fastDst, srcMAC, dstMAC, tc.seg)
			if err != nil {
				t.Fatalf("EncodeSegmentInto: %v", err)
			}

			if !bytes.Equal(got, want) {
				t.Fatalf("byte-for-byte mismatch:\n got (%dB): %x\nwant (%dB): %x", len(got), got, len(want), want)
			}

			// Verify DecodeSegment matches SegmentDecoder.Decode on the exact frame.
			wantSeg, err := gDec.Decode(want)
			if err != nil {
				t.Fatalf("SegmentDecoder.Decode: %v", err)
			}
			gotSeg, err := DecodeSegment(got, payloadBuf)
			if err != nil {
				t.Fatalf("DecodeSegment: %v", err)
			}

			if gotSeg.Local != wantSeg.Local || gotSeg.Remote != wantSeg.Remote {
				t.Fatalf("addr mismatch: got (%v,%v) want (%v,%v)", gotSeg.Local, gotSeg.Remote, wantSeg.Local, wantSeg.Remote)
			}
			if gotSeg.Seq != wantSeg.Seq || gotSeg.Ack != wantSeg.Ack || gotSeg.Window != wantSeg.Window {
				t.Fatalf("tcp header mismatch: got (%d,%d,%d) want (%d,%d,%d)", gotSeg.Seq, gotSeg.Ack, gotSeg.Window, wantSeg.Seq, wantSeg.Ack, wantSeg.Window)
			}
			if gotSeg.Flags != wantSeg.Flags {
				t.Fatalf("flags mismatch: got %+v want %+v", gotSeg.Flags, wantSeg.Flags)
			}
			if gotSeg.MSS != wantSeg.MSS || gotSeg.WScale != wantSeg.WScale || gotSeg.SACKOK != wantSeg.SACKOK ||
				gotSeg.HasTS != wantSeg.HasTS || gotSeg.TSVal != wantSeg.TSVal || gotSeg.TSEcr != wantSeg.TSEcr {
				t.Fatalf("options mismatch: got %+v want %+v", gotSeg, wantSeg)
			}
			if gotSeg.IPv4ID != wantSeg.IPv4ID || gotSeg.IPv4TTL != wantSeg.IPv4TTL || gotSeg.IPv4DF != wantSeg.IPv4DF ||
				gotSeg.IPv6HopLim != wantSeg.IPv6HopLim || gotSeg.IPv6Flow != wantSeg.IPv6Flow {
				t.Fatalf("ip header mismatch: got %+v want %+v", gotSeg, wantSeg)
			}
			if !bytes.Equal(gotSeg.Payload, wantSeg.Payload) {
				t.Fatalf("payload mismatch: got %dB want %dB", len(gotSeg.Payload), len(wantSeg.Payload))
			}

			// Also test trailing Ethernet padding (60B minimum Ethernet frame) is ignored!
			if len(got) < 60 {
				padded := make([]byte, 60)
				copy(padded, got)
				for i := len(got); i < 60; i++ {
					padded[i] = 0xAA // Non-zero padding must not leak into Payload
				}
				padSeg, err := DecodeSegment(padded, payloadBuf)
				if err != nil {
					t.Fatalf("DecodeSegment(padded): %v", err)
				}
				if len(padSeg.Payload) != len(wantSeg.Payload) {
					t.Fatalf("Ethernet padding leaked into TCP payload: got %dB want %dB", len(padSeg.Payload), len(wantSeg.Payload))
				}
			}
		})
	}
}

func TestEncodeSegmentInto_ZeroAllocs(t *testing.T) {
	srcMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}
	seg := tcpstate.Segment{
		Local:   netip.MustParseAddrPort("198.51.100.10:51234"),
		Remote:  netip.MustParseAddrPort("203.0.113.20:443"),
		IPv4ID:  100,
		IPv4TTL: 64,
		IPv4DF:  true,
		Seq:     1000,
		Ack:     2000,
		Window:  49152,
		Flags:   tcpstate.TCPFlags{PSH: true, ACK: true},
		HasTS:   true,
		TSVal:   5000,
		TSEcr:   4000,
		Payload: bytes.Repeat([]byte{0x42}, 1344),
	}
	dst := make([]byte, 2048)
	payloadBuf := make([]byte, 2048)

	encAllocs := testing.AllocsPerRun(100, func() {
		_, err := EncodeSegmentInto(dst, srcMAC, dstMAC, seg)
		if err != nil {
			t.Fatal(err)
		}
	})
	if encAllocs != 0 {
		t.Fatalf("EncodeSegmentInto allocated %.1f allocs/op, want 0", encAllocs)
	}

	frame, _ := EncodeSegmentInto(dst, srcMAC, dstMAC, seg)
	decAllocs := testing.AllocsPerRun(100, func() {
		_, err := DecodeSegment(frame, payloadBuf)
		if err != nil {
			t.Fatal(err)
		}
	})
	if decAllocs != 0 {
		t.Fatalf("DecodeSegment allocated %.1f allocs/op, want 0", decAllocs)
	}
}

func BenchmarkEncodeSegmentFast(b *testing.B) {
	srcMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}
	seg := tcpstate.Segment{
		Local:   netip.MustParseAddrPort("198.51.100.10:51234"),
		Remote:  netip.MustParseAddrPort("203.0.113.20:443"),
		IPv4ID:  100,
		IPv4TTL: 64,
		IPv4DF:  true,
		Seq:     1000,
		Ack:     2000,
		Window:  49152,
		Flags:   tcpstate.TCPFlags{PSH: true, ACK: true},
		HasTS:   true,
		TSVal:   5000,
		TSEcr:   4000,
		Payload: bytes.Repeat([]byte{0x42}, 1344),
	}
	dst := make([]byte, 2048)
	b.SetBytes(int64(len(seg.Payload) + 66))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := EncodeSegmentInto(dst, srcMAC, dstMAC, seg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeEthernetSegment(b *testing.B) {
	srcMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}
	seg := tcpstate.Segment{
		Local:   netip.MustParseAddrPort("198.51.100.10:51234"),
		Remote:  netip.MustParseAddrPort("203.0.113.20:443"),
		IPv4ID:  100,
		IPv4TTL: 64,
		IPv4DF:  true,
		Seq:     1000,
		Ack:     2000,
		Window:  49152,
		Flags:   tcpstate.TCPFlags{PSH: true, ACK: true},
		HasTS:   true,
		TSVal:   5000,
		TSEcr:   4000,
		Payload: bytes.Repeat([]byte{0x42}, 1344),
	}
	sbuf := gopacket.NewSerializeBuffer()
	b.SetBytes(int64(len(seg.Payload) + 66))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := EncodeEthernetSegment(sbuf, srcMAC, dstMAC, seg); err != nil {
			b.Fatal(err)
		}
	}
}
