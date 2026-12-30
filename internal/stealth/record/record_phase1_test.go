package record

import (
	"bytes"
	"testing"
)

func TestRecord_AES128GCM_And_ChaCha20_RoundTripAndFlags(t *testing.T) {
	ciphers := []string{CipherAES128GCM, CipherChaCha20Poly1305}
	for _, cName := range ciphers {
		t.Run(cName, func(t *testing.T) {
			key := testKey(t)
			const initSeq uint32 = 0x20406080

			framer, err := NewFramer(FramerOptions{
				Key:          key,
				Cipher:       cName,
				Direction:    DirClientToServer,
				InitialSeq:   initSeq,
				EffectiveMSS: 1428,
			})
			if err != nil {
				t.Fatalf("NewFramer(%s): %v", cName, err)
			}
			deframer, err := NewDeframer(DeframerOptions{
				Key:        key,
				Cipher:     cName,
				Direction:  DirClientToServer,
				InitialSeq: initSeq,
			})
			if err != nil {
				t.Fatalf("NewDeframer(%s): %v", cName, err)
			}

			if framer.Cipher() != cName || deframer.Cipher() != cName {
				t.Fatalf("cipher mismatch: framer=%q deframer=%q want=%q", framer.Cipher(), deframer.Cipher(), cName)
			}

			// 1. Verify exact 24-byte TotalOverhead for both AES-128-GCM and ChaCha20-Poly1305.
			msg := bytes.Repeat([]byte{0x5A}, 512)
			wire, seq, err := framer.Seal(msg)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			if len(wire) != len(msg)+TotalOverhead {
				t.Fatalf("expected wire len %d (TotalOverhead=%d), got %d", len(msg)+TotalOverhead, TotalOverhead, len(wire))
			}
			gotKCP := deframer.Feed(seq, wire)
			if len(gotKCP) != 1 || !bytes.Equal(gotKCP[0], msg) {
				t.Fatalf("KCP round-trip mismatch for %s", cName)
			}

			// 2. Verify FlagDatagram round-trip and exclusion from KCP Feed().
			dgram := []byte("unreliable-udp-datagram-payload")
			dWire, dSeq, err := framer.SealDatagram(dgram)
			if err != nil {
				t.Fatalf("SealDatagram: %v", err)
			}
			recs := deframer.FeedRecords(dSeq, dWire)
			if len(recs) != 1 || recs[0].Flags&FlagDatagram == 0 || !bytes.Equal(recs[0].Payload, dgram) {
				t.Fatalf("FlagDatagram decode mismatch: %+v", recs)
			}

			// 3. Verify FlagProbe exact padded wire size and FlagProbeAck unpadded round-trip.
			probePayload := []byte{0x00, 0x00, 0x00, 0x01, 0x05, 0x50}
			pWire, pSeq, err := framer.SealProbe(probePayload, 1360)
			if err != nil {
				t.Fatalf("SealProbe: %v", err)
			}
			if len(pWire) != 1360 {
				t.Fatalf("expected exact probe wire len 1360, got %d", len(pWire))
			}
			pRecs := deframer.FeedRecords(pSeq, pWire)
			if len(pRecs) != 1 || pRecs[0].Flags&FlagProbe == 0 || !bytes.Equal(pRecs[0].Payload, probePayload) {
				t.Fatalf("FlagProbe decode mismatch: %+v", pRecs)
			}

			aWire, aSeq, err := framer.SealProbeAck(probePayload)
			if err != nil {
				t.Fatalf("SealProbeAck: %v", err)
			}
			if len(aWire) != len(probePayload)+TotalOverhead {
				t.Fatalf("expected unpadded probe ack len %d, got %d", len(probePayload)+TotalOverhead, len(aWire))
			}
			aRecs := deframer.FeedRecords(aSeq, aWire)
			if len(aRecs) != 1 || aRecs[0].Flags&FlagProbeAck == 0 || !bytes.Equal(aRecs[0].Payload, probePayload) {
				t.Fatalf("FlagProbeAck decode mismatch: %+v", aRecs)
			}

			// 4. Verify directional nonce separation: opposite direction MUST fail auth.
			wrongDir, err := NewDeframer(DeframerOptions{
				Key:        key,
				Cipher:     cName,
				Direction:  DirServerToClient,
				InitialSeq: initSeq,
			})
			if err != nil {
				t.Fatal(err)
			}
			if out := wrongDir.FeedRecords(seq, wire); len(out) != 0 {
				t.Fatalf("expected opposite direction to fail auth for %s", cName)
			}
			if wrongDir.Stats().AuthFailures != 1 {
				t.Fatalf("expected 1 AuthFailure for opposite direction")
			}

			// 5. Verify dynamic SetEffectiveMSS updates MaxPayloadSize cleanly.
			if err := framer.SetEffectiveMSS(1280); err != nil {
				t.Fatalf("SetEffectiveMSS: %v", err)
			}
			if framer.MaxPayloadSize() != 1280-TotalOverhead {
				t.Fatalf("expected MaxPayloadSize=%d, got %d", 1280-TotalOverhead, framer.MaxPayloadSize())
			}
		})
	}
}

func TestRecord_InvalidCipherRejected(t *testing.T) {
	key := testKey(t)
	if _, err := NewFramer(FramerOptions{Key: key, Cipher: "rc4", Direction: DirClientToServer}); err == nil {
		t.Fatal("expected error for unsupported cipher in NewFramer")
	}
	if _, err := NewDeframer(DeframerOptions{Key: key, Cipher: "rc4", Direction: DirClientToServer}); err == nil {
		t.Fatal("expected error for unsupported cipher in NewDeframer")
	}
}

func benchmarkFramerSeal(b *testing.B, cipherName string) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	framer, err := NewFramer(FramerOptions{
		Key:          key,
		Cipher:       cipherName,
		Direction:    DirClientToServer,
		InitialSeq:   1000,
		EffectiveMSS: 1448,
	})
	if err != nil {
		b.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xAB}, 1320)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := framer.Seal(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFramerSeal_AES128GCM(b *testing.B) {
	benchmarkFramerSeal(b, CipherAES128GCM)
}

func BenchmarkFramerSeal_ChaCha20(b *testing.B) {
	benchmarkFramerSeal(b, CipherChaCha20Poly1305)
}

func TestRecord_SealInto_ZeroAllocs(t *testing.T) {
	key := testKey(t)
	framer, err := NewFramer(FramerOptions{
		Key:          key,
		Cipher:       CipherAES128GCM,
		Direction:    DirClientToServer,
		InitialSeq:   0x1000,
		EffectiveMSS: 1448,
	})
	if err != nil {
		t.Fatal(err)
	}
	deframer, err := NewDeframer(DeframerOptions{
		Key:        key,
		Cipher:     CipherAES128GCM,
		Direction:  DirClientToServer,
		InitialSeq: 0x1000,
	})
	if err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte{0xAB}, 1320)
	dst := make([]byte, 2048)

	// Warm up framer.plainScratch once.
	rec, seq, err := framer.SealInto(dst, payload)
	if err != nil {
		t.Fatalf("SealInto warmup: %v", err)
	}
	got := deframer.Feed(seq, rec)
	if len(got) != 1 || !bytes.Equal(got[0], payload) {
		t.Fatal("SealInto round-trip mismatch")
	}

	allocs := testing.AllocsPerRun(100, func() {
		_, _, err := framer.SealInto(dst, payload)
		if err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("SealInto allocated %.1f allocs/op, want 0", allocs)
	}
}

func BenchmarkFramerSealInto_AES128GCM(b *testing.B) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	framer, err := NewFramer(FramerOptions{
		Key:          key,
		Cipher:       CipherAES128GCM,
		Direction:    DirClientToServer,
		InitialSeq:   1000,
		EffectiveMSS: 1448,
	})
	if err != nil {
		b.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xAB}, 1320)
	dst := make([]byte, 2048)
	// Warm up internal scratch buffer.
	if _, _, err := framer.SealInto(dst, payload); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := framer.SealInto(dst, payload); err != nil {
			b.Fatal(err)
		}
	}
}
