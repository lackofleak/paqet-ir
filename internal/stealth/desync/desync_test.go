package desync

import (
	"bytes"
	"net/netip"
	"sort"
	"testing"

	"paqet/internal/stealth/tcpstate"
)

func sampleClientHelloSeg(sni string) tcpstate.Segment {
	return tcpstate.Segment{
		Local:      netip.MustParseAddrPort("198.51.100.10:51234"),
		Remote:     netip.MustParseAddrPort("203.0.113.20:443"),
		IPv4ID:     1000,
		IPv4TTL:    tcpstate.LinuxTTL,
		IPv4DF:     true,
		IPv6HopLim: tcpstate.LinuxHopLimit,
		Seq:        50000,
		Ack:        90000,
		Window:     502,
		Flags:      tcpstate.TCPFlags{PSH: true, ACK: true},
		HasTS:      true,
		TSVal:      12345,
		TSEcr:      54321,
		Payload:    BuildDecoyClientHello(sni),
	}
}

func TestNoneStrategy(t *testing.T) {
	st, err := New(Config{Strategy: StrategyNone})
	if err != nil {
		t.Fatalf("New(none): %v", err)
	}
	if st.Name() != StrategyNone {
		t.Fatalf("Name() = %q, want %q", st.Name(), StrategyNone)
	}
	if st.AffectsData() {
		t.Fatal("none strategy must not affect data path")
	}

	seg := sampleClientHelloSeg("blocked.example.test")
	out := st.TransformHandshake(seg)
	if len(out) != 1 || !bytes.Equal(out[0].Payload, seg.Payload) {
		t.Fatalf("none strategy mutated handshake segment: len=%d", len(out))
	}
	gotData := st.TransformData(seg)
	if gotData.Flags != seg.Flags {
		t.Fatalf("none strategy mutated data flags: %+v", gotData.Flags)
	}
}

func TestFindTLSClientHelloSNIOffset(t *testing.T) {
	target := "secret-gateway.example.test"
	ch := BuildDecoyClientHello(target)
	if !IsTLSClientHello(ch) {
		t.Fatal("expected BuildDecoyClientHello to be recognized as ClientHello")
	}

	start, end, ok := FindTLSClientHelloSNIOffset(ch)
	if !ok {
		t.Fatal("FindTLSClientHelloSNIOffset failed on valid ClientHello")
	}
	if got := string(ch[start:end]); got != target {
		t.Fatalf("SNI slice = %q, want %q", got, target)
	}

	// Non-ClientHello or truncated payloads must never panic.
	for _, bad := range [][]byte{
		nil,
		{},
		{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5}, // AppData, not Handshake
		ch[:10],
		ch[:45],
		ch[:start+2],
	} {
		_, _, _ = FindTLSClientHelloSNIOffset(bad)
	}
}

func TestSplitDisorder_AutoSNIAndExplicitOffset(t *testing.T) {
	targetSNI := "censored-target.example.test"
	orig := sampleClientHelloSeg(targetSNI)

	t.Run("auto_sni_split", func(t *testing.T) {
		st, err := New(Config{Strategy: StrategySplitDisorder})
		if err != nil {
			t.Fatalf("New(split_disorder): %v", err)
		}
		if st.AffectsData() {
			t.Fatal("split_disorder must not affect Data Mode")
		}

		segs := st.TransformHandshake(orig)
		if len(segs) < 2 || len(segs) > 3 {
			t.Fatalf("expected 2..3 split segments, got %d", len(segs))
		}
		// Must be emitted strictly out-of-order (descending Seq).
		for i := 1; i < len(segs); i++ {
			if !tcpstate.SeqBefore(segs[i].Seq, segs[i-1].Seq) {
				t.Fatalf("expected out-of-order descending Seq, got seg[%d].Seq=%d >= seg[%d].Seq=%d",
					i, segs[i].Seq, i-1, segs[i-1].Seq)
			}
		}
		// No single segment may contain the full target SNI in plaintext!
		for i, s := range segs {
			if bytes.Contains(s.Payload, []byte(targetSNI)) {
				t.Fatalf("segment %d still contains full target SNI %q", i, targetSNI)
			}
		}

		// Reassembling by ascending Seq must yield exact original ClientHello bytes.
		sorted := append([]tcpstate.Segment(nil), segs...)
		sort.Slice(sorted, func(i, j int) bool {
			return tcpstate.SeqBefore(sorted[i].Seq, sorted[j].Seq)
		})
		var reassembled []byte
		expectedSeq := orig.Seq
		for i, s := range sorted {
			if s.Seq != expectedSeq {
				t.Fatalf("chunk %d Seq=%d want %d", i, s.Seq, expectedSeq)
			}
			expectedSeq += uint32(len(s.Payload))
			reassembled = append(reassembled, s.Payload...)
			wantPSH := i == len(sorted)-1
			if s.Flags.PSH != wantPSH {
				t.Fatalf("chunk %d PSH=%v want %v", i, s.Flags.PSH, wantPSH)
			}
		}
		if !bytes.Equal(reassembled, orig.Payload) {
			t.Fatalf("reassembled ClientHello mismatch: got %dB want %dB", len(reassembled), len(orig.Payload))
		}
	})

	t.Run("explicit_split_offset", func(t *testing.T) {
		st, err := New(Config{Strategy: StrategySplitDisorder, SplitOffset: 17})
		if err != nil {
			t.Fatalf("New(split_disorder explicit): %v", err)
		}
		segs := st.TransformHandshake(orig)
		if len(segs) != 2 {
			t.Fatalf("expected 2 segments for explicit offset, got %d", len(segs))
		}
		if segs[0].Seq != orig.Seq+17 || segs[1].Seq != orig.Seq {
			t.Fatalf("unexpected out-of-order seqs: [%d, %d] want [%d, %d]", segs[0].Seq, segs[1].Seq, orig.Seq+17, orig.Seq)
		}
		if len(segs[1].Payload) != 17 {
			t.Fatalf("first logical chunk len=%d want 17", len(segs[1].Payload))
		}
	})

	t.Run("control_segments_untouched", func(t *testing.T) {
		st, _ := New(Config{Strategy: StrategySplitDisorder})
		syn := orig
		syn.Flags = tcpstate.TCPFlags{SYN: true}
		syn.Payload = nil
		if out := st.TransformHandshake(syn); len(out) != 1 || !out[0].Flags.SYN {
			t.Fatalf("SYN segment altered: %+v", out)
		}
	})
}

func TestTTLPoison_TTLAndBadSumModes(t *testing.T) {
	orig := sampleClientHelloSeg("blocked.example.test")

	t.Run("ttl_mode_default", func(t *testing.T) {
		st, err := New(Config{Strategy: StrategyTTLPoison})
		if err != nil {
			t.Fatalf("New(ttl_poison): %v", err)
		}
		if st.AffectsData() {
			t.Fatal("ttl_poison must not affect Data Mode")
		}
		segs := st.TransformHandshake(orig)
		if len(segs) != 2 {
			t.Fatalf("expected 2 segments [decoy, real], got %d", len(segs))
		}
		decoy, realSeg := segs[0], segs[1]
		if decoy.Seq != orig.Seq || realSeg.Seq != orig.Seq {
			t.Fatalf("expected decoy and real at identical Seq=%d, got decoy=%d real=%d", orig.Seq, decoy.Seq, realSeg.Seq)
		}
		if decoy.IPv4TTL != DefaultPoisonTTL || decoy.IPv6HopLim != DefaultPoisonTTL {
			t.Fatalf("decoy TTL/HopLim = (%d,%d), want %d", decoy.IPv4TTL, decoy.IPv6HopLim, DefaultPoisonTTL)
		}
		if decoy.CorruptTCPChecksum {
			t.Fatal("ttl mode decoy must keep valid TCP checksum")
		}
		if !IsTLSClientHello(decoy.Payload) || !bytes.Contains(decoy.Payload, []byte(DefaultDecoySNI)) {
			t.Fatal("decoy payload must be a valid ClientHello with benign decoy SNI")
		}
		if bytes.Contains(decoy.Payload, []byte("blocked.example.test")) {
			t.Fatal("decoy payload must not leak target SNI")
		}
		if realSeg.IPv4TTL != tcpstate.LinuxTTL || realSeg.CorruptTCPChecksum {
			t.Fatalf("real segment modified unexpectedly: TTL=%d badsum=%v", realSeg.IPv4TTL, realSeg.CorruptTCPChecksum)
		}
		if !bytes.Equal(realSeg.Payload, orig.Payload) {
			t.Fatal("real ClientHello payload mismatch")
		}
	})

	t.Run("badsum_mode", func(t *testing.T) {
		st, err := New(Config{
			Strategy:   StrategyTTLPoison,
			PoisonMode: PoisonModeBadSum,
			DecoySNI:   "cdn.benign.test",
		})
		if err != nil {
			t.Fatalf("New(ttl_poison badsum): %v", err)
		}
		segs := st.TransformHandshake(orig)
		if len(segs) != 2 {
			t.Fatalf("expected 2 segments, got %d", len(segs))
		}
		if !segs[0].CorruptTCPChecksum {
			t.Fatal("badsum decoy must set CorruptTCPChecksum=true")
		}
		if segs[0].IPv4TTL != tcpstate.LinuxTTL {
			t.Fatalf("badsum decoy should retain normal TTL=64, got %d", segs[0].IPv4TTL)
		}
		if segs[1].CorruptTCPChecksum {
			t.Fatal("real segment must NEVER set CorruptTCPChecksum=true")
		}
	})

	t.Run("validation", func(t *testing.T) {
		if _, err := New(Config{Strategy: StrategyTTLPoison, PoisonTTL: 20}); err == nil {
			t.Fatal("expected error for poison_ttl > 16")
		}
		if _, err := New(Config{Strategy: StrategyTTLPoison, PoisonMode: "invalid"}); err == nil {
			t.Fatal("expected error for invalid poison_mode")
		}
	})
}

func TestCustomFlags_ScheduleAndParsing(t *testing.T) {
	st, err := New(Config{
		Strategy:     StrategyCustomFlags,
		FlagSchedule: []string{"PA", "A", "FPA", "PA+ECE"},
	})
	if err != nil {
		t.Fatalf("New(custom_flags): %v", err)
	}
	if !st.AffectsData() {
		t.Fatal("custom_flags must report AffectsData()==true")
	}

	base := tcpstate.Segment{
		Flags:   tcpstate.TCPFlags{PSH: true, ACK: true},
		Payload: []byte("encrypted-app-data"),
	}

	want := []tcpstate.TCPFlags{
		{PSH: true, ACK: true},
		{ACK: true},
		{FIN: true, PSH: true, ACK: true},
		{PSH: true, ACK: true, ECE: true},
		{PSH: true, ACK: true}, // wraps around deterministically
	}
	for i, w := range want {
		got := st.TransformData(base)
		if got.Flags != w {
			t.Fatalf("step %d: got flags %+v, want %+v", i, got.Flags, w)
		}
	}

	// Zero-payload FIN teardown must NOT be overwritten.
	fin := tcpstate.Segment{Flags: tcpstate.TCPFlags{FIN: true, ACK: true}}
	if got := st.TransformData(fin); got.Flags != fin.Flags {
		t.Fatalf("zero-payload FIN altered: %+v", got.Flags)
	}

	// Default schedule when empty -> pure ACK ("A").
	defSt, err := New(Config{Strategy: StrategyCustomFlags})
	if err != nil {
		t.Fatalf("New(custom_flags default): %v", err)
	}
	if got := defSt.TransformData(base); got.Flags != (tcpstate.TCPFlags{ACK: true}) {
		t.Fatalf("default custom_flags got %+v, want pure ACK", got.Flags)
	}

	// Invalid flag specs rejected.
	for _, bad := range []string{"", "S", "SA", "R", "RA", "P", "PA+XYZ", "PA+"} {
		if _, err := ParseTCPFlags(bad); err == nil {
			t.Fatalf("expected ParseTCPFlags(%q) to fail", bad)
		}
	}
}

func TestComposeStrategies(t *testing.T) {
	s1, _ := New(Config{Strategy: StrategyTTLPoison, PoisonTTL: 4})
	s2, _ := New(Config{Strategy: StrategySplitDisorder})
	s3, _ := New(Config{Strategy: StrategyCustomFlags, FlagSchedule: []string{"A"}})

	composed := Compose(s1, s2, s3)
	if !composed.AffectsData() {
		t.Fatal("composed strategy including custom_flags must affect data")
	}

	orig := sampleClientHelloSeg("composed-target.example.test")
	out := composed.TransformHandshake(orig)
	// Decoy ClientHello (split into 3) + Real ClientHello (split into 3) = 6 segments, none leaking target SNI.
	if len(out) < 4 {
		t.Fatalf("expected >=4 composed segments, got %d", len(out))
	}
	for i, seg := range out {
		if bytes.Contains(seg.Payload, []byte("composed-target.example.test")) {
			t.Fatalf("composed segment %d leaked target SNI", i)
		}
	}
}
