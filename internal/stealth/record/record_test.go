package record

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"testing"
)

func testKey(t *testing.T) [32]byte {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRecord_RoundTripInitialPaddingAndCoverRecords(t *testing.T) {
	key := testKey(t)
	const initSeq uint32 = 0x10203040
	const effMSS = 1448

	framer, err := NewFramer(FramerOptions{
		Key:               key,
		Direction:         DirClientToServer,
		InitialSeq:        initSeq,
		EffectiveMSS:      effMSS,
		InitialPadPackets: 8,
		PadMinBytes:       32,
		PadMaxBytes:       256,
	})
	if err != nil {
		t.Fatal(err)
	}
	deframer, err := NewDeframer(DeframerOptions{
		Key:        key,
		Direction:  DirClientToServer,
		InitialSeq: initSeq,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Packets 1..8 must be padded within [32, 256] and never exceed effMSS.
	for i := 1; i <= 12; i++ {
		msg := []byte(fmt.Sprintf("kcp-packet-%02d", i))
		wire, seq, err := framer.Seal(msg)
		if err != nil {
			t.Fatalf("Seal(%d): %v", i, err)
		}
		if len(wire) > effMSS {
			t.Fatalf("packet %d exceeded effectiveMSS: %d > %d", i, len(wire), effMSS)
		}
		if wire[0] != 0x17 || wire[1] != 0x03 || wire[2] != 0x03 {
			t.Fatalf("packet %d bad TLS header: %x", i, wire[:5])
		}
		expectedUnpaddedLen := len(msg) + TotalOverhead
		if i <= 8 {
			padLen := len(wire) - expectedUnpaddedLen
			if padLen < 32 || padLen > 256 {
				t.Fatalf("packet %d expected padding in [32,256], got %d", i, padLen)
			}
		} else {
			if len(wire) != expectedUnpaddedLen {
				t.Fatalf("packet %d expected unpadded len %d, got %d", i, expectedUnpaddedLen, len(wire))
			}
		}

		out := deframer.Feed(seq, wire)
		if len(out) != 1 || !bytes.Equal(out[0], msg) {
			t.Fatalf("packet %d decode mismatch: got %v want %q", i, out, msg)
		}
	}

	// Cover record (payloadLen == 0) must authenticate cleanly and be dropped silently.
	coverWire, coverSeq, err := framer.SealCover()
	if err != nil {
		t.Fatalf("SealCover: %v", err)
	}
	if len(coverWire) <= TotalOverhead {
		t.Fatalf("expected non-empty padded cover record, got len %d", len(coverWire))
	}
	if out := deframer.Feed(coverSeq, coverWire); len(out) != 0 {
		t.Fatalf("expected cover record to yield 0 KCP payloads, got %d", len(out))
	}
	if st := deframer.Stats(); st.CoverDropped != 1 || st.RecordsDecoded != 13 {
		t.Fatalf("unexpected stats after cover record: %+v", st)
	}

	// Payload exceeding effectiveMSS - TotalOverhead must be rejected.
	tooBig := make([]byte, framer.MaxPayloadSize()+1)
	if _, _, err := framer.Seal(tooBig); err == nil {
		t.Fatalf("expected ErrPayloadTooLarge for oversized payload")
	}
}

func TestRecord_GROCoalescingAndSplitSegment(t *testing.T) {
	key := testKey(t)
	const initSeq uint32 = 100000

	framer, err := NewFramer(FramerOptions{
		Key:               key,
		Direction:         DirServerToClient,
		InitialSeq:        initSeq,
		EffectiveMSS:      1428,
		InitialPadPackets: 8,
		PadMinBytes:       16,
		PadMaxBytes:       64,
	})
	if err != nil {
		t.Fatal(err)
	}
	deframer, err := NewDeframer(DeframerOptions{
		Key:        key,
		Direction:  DirServerToClient,
		InitialSeq: initSeq,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Concatenate 5 encrypted TLS records into one single GRO-coalesced TCP payload.
	var want [][]byte
	var groBuf []byte
	var firstSeq uint32
	for i := 0; i < 5; i++ {
		p := []byte(fmt.Sprintf("gro-kcp-frame-%d-payload-data", i))
		want = append(want, p)
		wire, seq, err := framer.Seal(p)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstSeq = seq
		}
		groBuf = append(groBuf, wire...)
	}

	got := deframer.Feed(firstSeq, groBuf)
	if len(got) != 5 {
		t.Fatalf("expected 5 decoded records from GRO batch, got %d", len(got))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("GRO record %d mismatch: got %q want %q", i, got[i], want[i])
		}
	}

	// Split a single record across 2 contiguous middlebox TCP segments.
	splitMsg := []byte("split-across-two-tcp-segments-payload")
	splitWire, splitSeq, err := framer.Seal(splitMsg)
	if err != nil {
		t.Fatal(err)
	}
	cut := len(splitWire) / 2
	if out1 := deframer.Feed(splitSeq, splitWire[:cut]); len(out1) != 0 {
		t.Fatalf("expected 0 records from first half of split record, got %d", len(out1))
	}
	out2 := deframer.Feed(splitSeq+uint32(cut), splitWire[cut:])
	if len(out2) != 1 || !bytes.Equal(out2[0], splitMsg) {
		t.Fatalf("failed to reassemble contiguous split record: got %v", out2)
	}
}

func TestRecord_PacketLossAndOutOfOrderZeroHoL(t *testing.T) {
	key := testKey(t)
	const initSeq uint32 = 500000

	framer, _ := NewFramer(FramerOptions{
		Key:          key,
		Direction:    DirClientToServer,
		InitialSeq:   initSeq,
		EffectiveMSS: 1448,
	})
	deframer, _ := NewDeframer(DeframerOptions{
		Key:        key,
		Direction:  DirClientToServer,
		InitialSeq: initSeq,
	})

	type wireRec struct {
		wire []byte
		seq  uint32
		msg  []byte
	}
	var recs [5]wireRec
	for i := 0; i < 5; i++ {
		msg := []byte(fmt.Sprintf("zero-hol-packet-%d", i+1))
		w, s, err := framer.Seal(msg)
		if err != nil {
			t.Fatal(err)
		}
		recs[i] = wireRec{wire: w, seq: s, msg: msg}
	}

	// Drop #2 (idx 1) and #4 (idx 3); deliver #1, then #5 before #3!
	deliverOrder := []int{0, 4, 2}
	for _, idx := range deliverOrder {
		got := deframer.Feed(recs[idx].seq, recs[idx].wire)
		if len(got) != 1 || !bytes.Equal(got[0], recs[idx].msg) {
			t.Fatalf("packet #%d failed immediate zero-HoL decode: got %v want %q", idx+1, got, recs[idx].msg)
		}
	}
}

func TestRecord_TamperedAndOversizedRejection(t *testing.T) {
	key := testKey(t)
	const initSeq uint32 = 777777

	framer, _ := NewFramer(FramerOptions{
		Key:          key,
		Direction:    DirClientToServer,
		InitialSeq:   initSeq,
		EffectiveMSS: 1448,
	})
	deframer, _ := NewDeframer(DeframerOptions{
		Key:        key,
		Direction:  DirClientToServer,
		InitialSeq: initSeq,
	})

	w1, s1, _ := framer.Seal([]byte("good-1"))
	w2, s2, _ := framer.Seal([]byte("tampered-2"))
	w3, s3, _ := framer.Seal([]byte("good-3"))

	// Flip a ciphertext bit in w2.
	w2Bad := append([]byte(nil), w2...)
	w2Bad[len(w2Bad)-1] ^= 0xFF

	// Deliver w1, w2Bad, w3 coalesced in one GRO buffer: w1 and w3 MUST succeed, w2Bad MUST fail!
	var batch []byte
	batch = append(batch, w1...)
	batch = append(batch, w2Bad...)
	batch = append(batch, w3...)

	got := deframer.Feed(s1, batch)
	if len(got) != 2 || !bytes.Equal(got[0], []byte("good-1")) || !bytes.Equal(got[1], []byte("good-3")) {
		t.Fatalf("expected [good-1, good-3] despite tampered middle record, got %q", got)
	}
	if st := deframer.Stats(); st.AuthFailures != 1 {
		t.Fatalf("expected 1 AuthFailure, got %+v", st)
	}

	// Oversized TLS record (> 16384 + 256) must be rejected cleanly without corrupting later records.
	oversized := make([]byte, 32)
	oversized[0] = RecordTypeAppData
	oversized[1] = TLSVersionMajor
	oversized[2] = TLSVersionMinor
	binary.BigEndian.PutUint16(oversized[3:5], MaxCiphertextLen+1)
	if out := deframer.Feed(s3+uint32(len(w3)), oversized); len(out) != 0 {
		t.Fatalf("expected oversized record to be rejected, got %v", out)
	}
	if st := deframer.Stats(); st.MalformedDrops != 1 {
		t.Fatalf("expected 1 MalformedDrop, got %+v", st)
	}

	// Subsequent valid record still decrypts cleanly.
	w4, s4, _ := framer.Seal([]byte("good-4-after-bad"))
	_ = s2
	got4 := deframer.Feed(s4, w4)
	if len(got4) != 1 || !bytes.Equal(got4[0], []byte("good-4-after-bad")) {
		t.Fatalf("subsequent valid record failed after bad record: got %v", got4)
	}
}

func TestRecord_32BitSeqWraparound(t *testing.T) {
	key := testKey(t)
	// Start right before uint32 wraparound: 0xFFFFFF00 -> crosses 0x00000000 -> 0x00000100+
	const initSeq uint32 = 0xFFFFFF00

	framer, _ := NewFramer(FramerOptions{
		Key:          key,
		Direction:    DirClientToServer,
		InitialSeq:   initSeq,
		EffectiveMSS: 1448,
	})
	deframer, _ := NewDeframer(DeframerOptions{
		Key:        key,
		Direction:  DirClientToServer,
		InitialSeq: initSeq,
	})

	type item struct {
		wire []byte
		seq  uint32
		msg  []byte
	}
	var items []item
	for i := 0; i < 8; i++ {
		msg := bytes.Repeat([]byte{byte('A' + i)}, 100)
		w, s, err := framer.Seal(msg)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, item{wire: w, seq: s, msg: msg})
	}

	// Verify we actually crossed uint32 wraparound.
	if items[0].seq != 0xFFFFFF00 || items[len(items)-1].seq > 0x00001000 {
		t.Fatalf("expected seq wraparound, got first=%#x last=%#x", items[0].seq, items[len(items)-1].seq)
	}

	// Deliver across wraparound including out-of-order across the 0xFFFFFFFF -> 0x00000000 boundary!
	// Specifically deliver item[4] (post-wrap) BEFORE item[2] (pre-wrap) and drop item[1].
	order := []int{0, 4, 2, 3, 5, 6, 7}
	for _, idx := range order {
		got := deframer.Feed(items[idx].seq, items[idx].wire)
		if len(got) != 1 || !bytes.Equal(got[0], items[idx].msg) {
			t.Fatalf("wraparound item %d (seq=%#x) failed: got %v", idx, items[idx].seq, got)
		}
	}

	if deframer.MaxExtSeq() <= 0xFFFFFFFF {
		t.Fatalf("expected 64-bit maxExtSeq > 0xFFFFFFFF after wraparound, got %#x", deframer.MaxExtSeq())
	}
}
