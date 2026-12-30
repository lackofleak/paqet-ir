package record

import (
	"bytes"
	"math"
	"testing"
)

func TestRecord_Phase3_CoalescedMultiSegmentAndSmartControlPadding(t *testing.T) {
	key := testKey(t)
	const initSeq uint32 = 0x55001000
	const effMSS = 1428

	framer, err := NewFramer(FramerOptions{
		Key:                key,
		Cipher:             CipherAES128GCM,
		Direction:          DirClientToServer,
		InitialSeq:         initSeq,
		EffectiveMSS:       effMSS,
		ControlPadMaxBytes: 64,
	})
	if err != nil {
		t.Fatalf("NewFramer: %v", err)
	}
	deframer, err := NewDeframer(DeframerOptions{
		Key:        key,
		Cipher:     CipherAES128GCM,
		Direction:  DirClientToServer,
		InitialSeq: initSeq,
	})
	if err != nil {
		t.Fatalf("NewDeframer: %v", err)
	}

	// 1. Multi-segment coalesced TLS record (3 x 1200B frames -> 1 TLS record spanning 3 TCP segments).
	f1 := bytes.Repeat([]byte{0x11}, 1200)
	f2 := bytes.Repeat([]byte{0x22}, 1200)
	f3 := bytes.Repeat([]byte{0x33}, 1200)
	wireRec, seq, err := framer.SealCoalesced([][]byte{f1, f2, f3})
	if err != nil {
		t.Fatalf("SealCoalesced: %v", err)
	}
	if len(wireRec) <= effMSS*2 {
		t.Fatalf("expected coalesced wire record > 2*effMSS (%d), got %d", effMSS*2, len(wireRec))
	}
	if wireRec[0] != RecordTypeAppData || wireRec[1] != TLSVersionMajor || wireRec[2] != TLSVersionMinor {
		t.Fatalf("expected 17 03 03 TLS 1.3 header at start of coalesced record")
	}

	// Slice across contiguous effMSS TCP segments and feed one-by-one.
	var decoded []DecodedRecord
	segs := 0
	for off := 0; off < len(wireRec); off += effMSS {
		end := off + effMSS
		if end > len(wireRec) {
			end = len(wireRec)
		}
		segs++
		recs := deframer.FeedRecords(seq+uint32(off), wireRec[off:end])
		decoded = append(decoded, recs...)
	}
	if segs != 3 {
		t.Fatalf("expected 3 TCP segments, got %d", segs)
	}
	if len(decoded) != 3 {
		t.Fatalf("expected 3 unpacked sub-records, got %d", len(decoded))
	}
	if !bytes.Equal(decoded[0].Payload, f1) || !bytes.Equal(decoded[1].Payload, f2) || !bytes.Equal(decoded[2].Payload, f3) {
		t.Fatalf("coalesced sub-record payload mismatch")
	}
	if deframer.Stats().CoalescedDecoded != 1 {
		t.Fatalf("expected CoalescedDecoded=1, got %d", deframer.Stats().CoalescedDecoded)
	}

	// 2. Smart Control Padding: small (<256B) packets get randomized padding in [16..64];
	//    full-MTU (>=256B) bulk packets get ZERO padding and 0 allocs/op!
	smallPkt := bytes.Repeat([]byte{0x44}, 40)
	distinctLens := make(map[int]struct{})
	var lens []float64
	for i := 0; i < 64; i++ {
		w, s, err := framer.Seal(smallPkt)
		if err != nil {
			t.Fatalf("Seal small: %v", err)
		}
		pad := len(w) - len(smallPkt) - TotalOverhead
		if pad < ControlPadMinBytes || pad > 64 {
			t.Fatalf("small packet pad=%d out of [%d, 64]", pad, ControlPadMinBytes)
		}
		distinctLens[len(w)] = struct{}{}
		lens = append(lens, float64(len(w)))
		got := deframer.Feed(s, w)
		if len(got) != 1 || !bytes.Equal(got[0], smallPkt) {
			t.Fatalf("small padded round-trip failed at iter %d", i)
		}
	}
	if len(distinctLens) < 8 {
		t.Fatalf("expected randomized wire lengths for small control packets, got only %d distinct sizes", len(distinctLens))
	}
	mean := 0.0
	for _, v := range lens {
		mean += v
	}
	mean /= float64(len(lens))
	variance := 0.0
	for _, v := range lens {
		d := v - mean
		variance += d * d
	}
	stddev := math.Sqrt(variance / float64(len(lens)))
	if stddev < 5.0 {
		t.Fatalf("expected meaningful small-packet wire-length stddev >= 5.0B, got %.2fB", stddev)
	}

	// Bulk packet (>= 256B): ZERO padding added and 0 heap allocations on SealInto!
	bulkPkt := bytes.Repeat([]byte{0x77}, 1320)
	dst := make([]byte, 2048)
	bWire, bSeq, err := framer.SealInto(dst, bulkPkt)
	if err != nil {
		t.Fatalf("SealInto bulk: %v", err)
	}
	if len(bWire) != len(bulkPkt)+TotalOverhead {
		t.Fatalf("bulk packet must NOT be padded: got len=%d want=%d", len(bWire), len(bulkPkt)+TotalOverhead)
	}
	if got := deframer.Feed(bSeq, bWire); len(got) != 1 || !bytes.Equal(got[0], bulkPkt) {
		t.Fatalf("bulk packet round-trip mismatch")
	}

	allocs := testing.AllocsPerRun(100, func() {
		if _, _, err := framer.SealInto(dst, bulkPkt); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("SealInto bulk with ControlPadMaxBytes enabled allocated %.1f allocs/op, want 0", allocs)
	}
}
