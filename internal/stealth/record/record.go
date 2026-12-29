package record

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// TLS 1.3 Application Data record header bytes: 0x17 0x03 0x03 <uint16_be(len)>.
	RecordTypeAppData byte = 0x17
	TLSVersionMajor   byte = 0x03
	TLSVersionMinor   byte = 0x03

	RecordHeaderLen  = 5
	InnerHeaderLen   = 3 // [flags(1B)][payloadLen(2B)]
	AEADTagLen       = chacha20poly1305.Overhead // 16 bytes
	TotalOverhead    = RecordHeaderLen + InnerHeaderLen + AEADTagLen // 24 bytes
	MinCiphertextLen = InnerHeaderLen + AEADTagLen                   // 19 bytes
	MaxCiphertextLen = 16384 + 256                                   // 16640 bytes (RFC 8446 §5.2)
	MaxRecordWireLen = RecordHeaderLen + MaxCiphertextLen            // 16645 bytes

	// Direction domain bytes for 12-byte AEAD nonces.
	DirClientToServer byte = 0x01
	DirServerToClient byte = 0x02

	// Inner envelope flags.
	FlagPadded byte = 0x01
	FlagCover  byte = 0x02

	defaultCoverPadBytes = 32
)

var (
	ErrPayloadTooLarge  = errors.New("record: payload exceeds effective MSS minus framing overhead")
	ErrInvalidDirection = errors.New("record: direction must be DirClientToServer or DirServerToClient")
)

// FramerOptions configures TX TLS 1.3 Application Data AEAD framing.
type FramerOptions struct {
	Key               [32]byte
	Direction         byte   // DirClientToServer or DirServerToClient
	InitialSeq        uint32 // Exact TCP SndNxt at Data Mode handoff
	EffectiveMSS      int    // Max single TCP segment payload (0 => MaxRecordWireLen)
	InitialPadPackets int    // Number of initial session packets receiving randomized padding
	PadMinBytes       int
	PadMaxBytes       int
}

// Framer seals KCP datagrams (and cover packets) into sequence-bound ChaCha20-Poly1305
// TLS 1.3 Application Data records aligned 1-per-TCP-segment (Rule A & Rule B).
type Framer struct {
	mu sync.Mutex

	aead         cipher.AEAD
	dir          byte
	extSeq       uint64
	effectiveMSS int
	initPadPkts  int
	padMin       int
	padMax       int
	pktCount     uint64
}

// NewFramer constructs a sequence-bound TX record framer.
func NewFramer(opts FramerOptions) (*Framer, error) {
	if opts.Direction != DirClientToServer && opts.Direction != DirServerToClient {
		return nil, ErrInvalidDirection
	}
	aead, err := chacha20poly1305.New(opts.Key[:])
	if err != nil {
		return nil, fmt.Errorf("record: init chacha20poly1305: %w", err)
	}
	effMSS := opts.EffectiveMSS
	if effMSS <= 0 || effMSS > MaxRecordWireLen {
		effMSS = MaxRecordWireLen
	}
	if effMSS <= TotalOverhead {
		return nil, fmt.Errorf("record: effective MSS %d too small (must be > %d)", effMSS, TotalOverhead)
	}
	padMin := opts.PadMinBytes
	padMax := opts.PadMaxBytes
	if padMin < 0 {
		padMin = 0
	}
	if padMax < padMin {
		padMax = padMin
	}
	initPad := opts.InitialPadPackets
	if initPad < 0 {
		initPad = 0
	}

	return &Framer{
		aead:         aead,
		dir:          opts.Direction,
		extSeq:       uint64(opts.InitialSeq),
		effectiveMSS: effMSS,
		initPadPkts:  initPad,
		padMin:       padMin,
		padMax:       padMax,
	}, nil
}

// MaxPayloadSize returns the maximum KCP datagram size that fits in one TCP segment.
func (f *Framer) MaxPayloadSize() int {
	return f.effectiveMSS - TotalOverhead
}

// NextSeq returns the 32-bit TCP sequence number that will be bound to the next sealed record.
func (f *Framer) NextSeq() uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return uint32(f.extSeq)
}

// ExtSeq returns the current 64-bit extended sequence counter.
func (f *Framer) ExtSeq() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.extSeq
}

// Seal encrypts kcpPayload into a single TLS 1.3 Application Data record bound to
// the current TCP sequence number and advances the sequence counter by len(wireRecord).
// Passing an empty/nil slice creates a valid authenticated cover/padding record.
func (f *Framer) Seal(kcpPayload []byte) (wireRecord []byte, recSeq uint32, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	maxPayload := f.effectiveMSS - TotalOverhead
	if len(kcpPayload) > maxPayload || len(kcpPayload) > 0xFFFF {
		return nil, 0, fmt.Errorf("%w: payload=%d max=%d", ErrPayloadTooLarge, len(kcpPayload), maxPayload)
	}

	isCover := len(kcpPayload) == 0
	availPad := maxPayload - len(kcpPayload)
	padLen := 0

	if int(f.pktCount) < f.initPadPkts && f.padMax > 0 && availPad > 0 {
		padLen = randomIntInRange(f.padMin, f.padMax)
		if padLen > availPad {
			padLen = availPad
		}
	} else if isCover && availPad > 0 {
		minC := f.padMin
		maxC := f.padMax
		if maxC == 0 {
			minC = defaultCoverPadBytes
			maxC = defaultCoverPadBytes * 2
		}
		padLen = randomIntInRange(minC, maxC)
		if padLen == 0 {
			padLen = defaultCoverPadBytes
		}
		if padLen > availPad {
			padLen = availPad
		}
	}

	plainLen := InnerHeaderLen + len(kcpPayload) + padLen
	cipherLen := plainLen + AEADTagLen
	if cipherLen > MaxCiphertextLen {
		return nil, 0, fmt.Errorf("%w: ciphertext=%d max=%d", ErrPayloadTooLarge, cipherLen, MaxCiphertextLen)
	}

	plain := make([]byte, plainLen)
	var flags byte
	if padLen > 0 {
		flags |= FlagPadded
	}
	if isCover {
		flags |= FlagCover
	}
	plain[0] = flags
	binary.BigEndian.PutUint16(plain[1:3], uint16(len(kcpPayload)))
	copy(plain[3:], kcpPayload)
	if padLen > 0 {
		_, _ = rand.Read(plain[3+len(kcpPayload):])
	}

	wire := make([]byte, RecordHeaderLen+cipherLen)
	wire[0] = RecordTypeAppData
	wire[1] = TLSVersionMajor
	wire[2] = TLSVersionMinor
	binary.BigEndian.PutUint16(wire[3:5], uint16(cipherLen))

	recordExtSeq := f.extSeq
	nonce := makeNonce(f.dir, recordExtSeq)
	f.aead.Seal(wire[RecordHeaderLen:RecordHeaderLen], nonce[:], plain, wire[0:RecordHeaderLen])

	f.extSeq += uint64(len(wire))
	f.pktCount++
	return wire, uint32(recordExtSeq), nil
}

// SealCover creates a valid authenticated cover/padding record (payloadLen == 0).
func (f *Framer) SealCover() ([]byte, uint32, error) {
	return f.Seal(nil)
}

// DeframerOptions configures RX GRO-safe zero-HoL record parsing & AEAD verification.
type DeframerOptions struct {
	Key        [32]byte
	Direction  byte   // Expected sender direction (DirClientToServer or DirServerToClient)
	InitialSeq uint32 // Exact TCP RcvNxt at Data Mode handoff
}

// DeframerStats tracks RX record parsing outcomes for diagnostics and testing.
type DeframerStats struct {
	RecordsDecoded uint64
	CoverDropped   uint64
	AuthFailures   uint64
	MalformedDrops uint64
	SplitResets    uint64
}

// Deframer parses TLS 1.3 Application Data records from arbitrary (possibly GRO-coalesced,
// reordered, lossy, or middlebox-split) TCP segment payloads with zero Head-of-Line blocking.
type Deframer struct {
	mu sync.Mutex

	aead      cipher.AEAD
	dir       byte
	maxExtSeq uint64

	// Small bounded remainder buffer for a single record split across contiguous TCP segments.
	remBuf             []byte
	remStartSeq        uint32
	remExpectedNextSeq uint32

	stats DeframerStats
}

// NewDeframer constructs a GRO-safe, zero-HoL RX record deframer.
func NewDeframer(opts DeframerOptions) (*Deframer, error) {
	if opts.Direction != DirClientToServer && opts.Direction != DirServerToClient {
		return nil, ErrInvalidDirection
	}
	aead, err := chacha20poly1305.New(opts.Key[:])
	if err != nil {
		return nil, fmt.Errorf("record: init chacha20poly1305: %w", err)
	}
	return &Deframer{
		aead:      aead,
		dir:       opts.Direction,
		maxExtSeq: uint64(opts.InitialSeq),
	}, nil
}

// Stats returns a snapshot of the deframer's counters.
func (d *Deframer) Stats() DeframerStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stats
}

// MaxExtSeq returns the highest authenticated 64-bit extended sequence number seen.
func (d *Deframer) MaxExtSeq() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.maxExtSeq
}

// Feed processes an incoming TCP segment payload starting at segSeq and returns
// all authenticated KCP payloads decoded from it immediately (dropping cover records
// with payloadLen == 0 and rejecting malformed/tampered records without blocking).
func (d *Deframer) Feed(segSeq uint32, tcpPayload []byte) [][]byte {
	if len(tcpPayload) == 0 {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	var data []byte
	var startSeq uint32

	if len(d.remBuf) > 0 {
		if segSeq == d.remExpectedNextSeq {
			// Contiguous continuation of a split record.
			if len(d.remBuf) > MaxRecordWireLen {
				d.remBuf = nil
				d.stats.SplitResets++
				data = tcpPayload
				startSeq = segSeq
			} else {
				combined := make([]byte, len(d.remBuf)+len(tcpPayload))
				copy(combined, d.remBuf)
				copy(combined[len(d.remBuf):], tcpPayload)
				startSeq = d.remStartSeq
				data = combined
				d.remBuf = nil
			}
		} else {
			// Non-contiguous segment arrived: drop stale remainder immediately (zero HoL blocking!).
			d.remBuf = nil
			d.stats.SplitResets++
			data = tcpPayload
			startSeq = segSeq
		}
	} else {
		data = tcpPayload
		startSeq = segSeq
	}

	var out [][]byte
	offset := 0

	for offset < len(data) {
		rem := len(data) - offset
		if rem < RecordHeaderLen {
			// Possible split 5-byte TLS record header at segment tail.
			if couldBeTLSHeaderPrefix(data[offset:]) {
				d.saveRemainderLocked(data[offset:], startSeq+uint32(offset), startSeq+uint32(len(data)))
			} else {
				d.stats.MalformedDrops++
			}
			break
		}

		// Verify TLS 1.3 Application Data header: 0x17 0x03 0x03 <uint16_be(recLen)>.
		if data[offset] != RecordTypeAppData || data[offset+1] != TLSVersionMajor || data[offset+2] != TLSVersionMinor {
			d.stats.MalformedDrops++
			break
		}

		recLen := int(binary.BigEndian.Uint16(data[offset+3 : offset+5]))
		if recLen < MinCiphertextLen || recLen > MaxCiphertextLen {
			d.stats.MalformedDrops++
			break
		}

		totalRecLen := RecordHeaderLen + recLen
		if offset+totalRecLen > len(data) {
			// Single record split across TCP segments: buffer remainder bounded by MaxRecordWireLen.
			tail := data[offset:]
			if len(tail) <= MaxRecordWireLen {
				d.saveRemainderLocked(tail, startSeq+uint32(offset), startSeq+uint32(len(data)))
			} else {
				d.stats.MalformedDrops++
			}
			break
		}

		recSeq32 := startSeq + uint32(offset)
		extSeq, ok := d.resolveExtSeqLocked(recSeq32)
		if !ok {
			d.stats.AuthFailures++
			offset += totalRecLen
			continue
		}

		aad := data[offset : offset+RecordHeaderLen]
		ciphertext := data[offset+RecordHeaderLen : offset+totalRecLen]
		nonce := makeNonce(d.dir, extSeq)

		plaintext, err := d.aead.Open(nil, nonce[:], ciphertext, aad)
		if err != nil {
			// Tampered or mismatched record: reject cleanly without poisoning maxExtSeq or later records.
			d.stats.AuthFailures++
			offset += totalRecLen
			continue
		}

		if len(plaintext) < InnerHeaderLen {
			d.stats.MalformedDrops++
			offset += totalRecLen
			continue
		}

		payloadLen := int(binary.BigEndian.Uint16(plaintext[1:3]))
		if InnerHeaderLen+payloadLen > len(plaintext) {
			d.stats.MalformedDrops++
			offset += totalRecLen
			continue
		}

		// Authentication succeeded: safely advance 64-bit sequence watermark.
		if extSeq > d.maxExtSeq {
			d.maxExtSeq = extSeq
		}

		d.stats.RecordsDecoded++
		if payloadLen == 0 {
			d.stats.CoverDropped++
		} else {
			pkt := make([]byte, payloadLen)
			copy(pkt, plaintext[InnerHeaderLen:InnerHeaderLen+payloadLen])
			out = append(out, pkt)
		}

		offset += totalRecLen
	}

	return out
}

func (d *Deframer) resolveExtSeqLocked(seq32 uint32) (uint64, bool) {
	delta := int64(int32(seq32 - uint32(d.maxExtSeq)))
	if delta < 0 && uint64(-delta) > d.maxExtSeq {
		return 0, false
	}
	return uint64(int64(d.maxExtSeq) + delta), true
}

func (d *Deframer) saveRemainderLocked(tail []byte, startSeq, expectedNextSeq uint32) {
	d.remBuf = make([]byte, len(tail))
	copy(d.remBuf, tail)
	d.remStartSeq = startSeq
	d.remExpectedNextSeq = expectedNextSeq
}

func couldBeTLSHeaderPrefix(b []byte) bool {
	if len(b) == 0 || b[0] != RecordTypeAppData {
		return false
	}
	if len(b) >= 2 && b[1] != TLSVersionMajor {
		return false
	}
	if len(b) >= 3 && b[2] != TLSVersionMinor {
		return false
	}
	return true
}

func makeNonce(dir byte, extSeq uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	nonce[0] = dir
	// nonce[1..3] are 0x00, 0x00, 0x00
	binary.BigEndian.PutUint64(nonce[4:12], extSeq)
	return nonce
}

func randomIntInRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	span := uint32(maxVal - minVal + 1)
	var b [4]byte
	_, _ = rand.Read(b[:])
	return minVal + int(binary.BigEndian.Uint32(b[:])%span)
}
