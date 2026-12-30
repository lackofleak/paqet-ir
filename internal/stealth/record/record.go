package record

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
)

const (
	// TLS 1.3 Application Data record header bytes: 0x17 0x03 0x03 <uint16_be(len)>.
	RecordTypeAppData byte = 0x17
	TLSVersionMajor   byte = 0x03
	TLSVersionMinor   byte = 0x03

	RecordHeaderLen  = 5
	InnerHeaderLen   = 3                                             // [flags(1B)][payloadLen(2B)]
	AEADTagLen       = chacha20poly1305.Overhead                     // 16 bytes (identical for AES-128-GCM and ChaCha20-Poly1305)
	AEADNonceLen     = chacha20poly1305.NonceSize                    // 12 bytes (identical for AES-128-GCM and ChaCha20-Poly1305)
	TotalOverhead    = RecordHeaderLen + InnerHeaderLen + AEADTagLen // 24 bytes
	MinCiphertextLen = InnerHeaderLen + AEADTagLen                   // 19 bytes
	MaxCiphertextLen = 16384 + 256                                   // 16640 bytes (RFC 8446 §5.2)
	MaxRecordWireLen = RecordHeaderLen + MaxCiphertextLen            // 16645 bytes

	// Supported AEAD cipher identifiers.
	CipherChaCha20Poly1305 = "chacha20poly1305"
	CipherAES128GCM        = "aes128gcm"

	// Direction domain bytes for 12-byte AEAD nonces.
	DirClientToServer byte = 0x01
	DirServerToClient byte = 0x02

	// Inner envelope flags.
	FlagPadded    byte = 0x01
	FlagCover     byte = 0x02
	FlagDatagram  byte = 0x04
	FlagProbe     byte = 0x08
	FlagProbeAck  byte = 0x10
	FlagCoalesced byte = 0x20

	ControlPadThreshold  = 256 // Only packets strictly smaller than 256B receive smart control padding
	ControlPadMinBytes   = 16
	defaultCoverPadBytes = 32
)

var (
	ErrPayloadTooLarge  = errors.New("record: payload exceeds effective MSS minus framing overhead")
	ErrInvalidDirection = errors.New("record: direction must be DirClientToServer or DirServerToClient")
	ErrInvalidCipher    = errors.New("record: unsupported AEAD cipher")
)

// HasHardwareAES reports whether the current CPU supports hardware-accelerated AES
// (AES-NI + PCLMULQDQ on x86_64, AES + PMULL on ARM64, or s390x AES).
func HasHardwareAES() bool {
	return (cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ) ||
		(cpu.ARM64.HasAES && cpu.ARM64.HasPMULL) ||
		cpu.S390X.HasAES
}

// NormalizeCipher normalizes a cipher name, defaulting empty string to ChaCha20-Poly1305
// for backward compatibility with callers that omit Cipher.
func NormalizeCipher(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", CipherChaCha20Poly1305:
		return CipherChaCha20Poly1305, nil
	case CipherAES128GCM:
		return CipherAES128GCM, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidCipher, name)
	}
}

func newAEAD(cipherName string, key [32]byte) (cipher.AEAD, string, error) {
	norm, err := NormalizeCipher(cipherName)
	if err != nil {
		return nil, "", err
	}
	switch norm {
	case CipherAES128GCM:
		block, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, "", fmt.Errorf("record: init aes128: %w", err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, "", fmt.Errorf("record: init aes128gcm: %w", err)
		}
		return aead, norm, nil
	default:
		aead, err := chacha20poly1305.New(key[:])
		if err != nil {
			return nil, "", fmt.Errorf("record: init chacha20poly1305: %w", err)
		}
		return aead, norm, nil
	}
}

// DecodedRecord represents a single authenticated inner record decoded by Deframer.
type DecodedRecord struct {
	Flags   byte
	Payload []byte
	WireLen int
}

// FramerOptions configures TX TLS 1.3 Application Data AEAD framing.
type FramerOptions struct {
	Key                [32]byte
	Cipher             string // "" or "chacha20poly1305" (default), or "aes128gcm"
	Direction          byte   // DirClientToServer or DirServerToClient
	InitialSeq         uint32 // Exact TCP SndNxt at Data Mode handoff
	EffectiveMSS       int    // Max single TCP segment payload (0 => MaxRecordWireLen)
	InitialPadPackets  int    // Number of initial session packets receiving randomized padding
	PadMinBytes        int
	PadMaxBytes        int
	ControlPadMaxBytes int // Randomized padding ceiling (16..max) for small (<256B) packets; 0 disables
}

// Framer seals KCP/irproto datagrams, unreliable UDP datagrams, PLPMTUD probes, coalesced bursts,
// and cover records into sequence-bound AEAD TLS 1.3 Application Data records.
type Framer struct {
	mu sync.Mutex

	aead          cipher.AEAD
	cipherName    string
	dir           byte
	extSeq        uint64
	effectiveMSS  atomic.Int32
	initPadPkts   int
	padMin        int
	padMax        int
	controlPadMax int
	pktCount      uint64
	prngState     uint64
	plainScratch  []byte
	nonceBuf      [AEADNonceLen]byte
}

// NewFramer constructs a sequence-bound TX record framer.
func NewFramer(opts FramerOptions) (*Framer, error) {
	if opts.Direction != DirClientToServer && opts.Direction != DirServerToClient {
		return nil, ErrInvalidDirection
	}
	aead, cipherName, err := newAEAD(opts.Cipher, opts.Key)
	if err != nil {
		return nil, err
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
	ctrlPadMax := opts.ControlPadMaxBytes
	if ctrlPadMax < 0 {
		ctrlPadMax = 0
	}
	var seedBuf [8]byte
	_, _ = rand.Read(seedBuf[:])
	seed := binary.BigEndian.Uint64(seedBuf[:])
	if seed == 0 {
		seed = 0x9e3779b97f4a7c15
	}

	f := &Framer{
		aead:          aead,
		cipherName:    cipherName,
		dir:           opts.Direction,
		extSeq:        uint64(opts.InitialSeq),
		initPadPkts:   initPad,
		padMin:        padMin,
		padMax:        padMax,
		controlPadMax: ctrlPadMax,
		prngState:     seed,
	}
	f.effectiveMSS.Store(int32(effMSS))
	return f, nil
}

// Cipher returns the normalized AEAD cipher name used by this Framer.
func (f *Framer) Cipher() string {
	return f.cipherName
}

// EffectiveMSS returns the current maximum single TCP segment payload size.
func (f *Framer) EffectiveMSS() int {
	return int(f.effectiveMSS.Load())
}

// SetEffectiveMSS dynamically adjusts the Framer's maximum single-segment wire size
// (used by RFC 8899 PLPMTUD when stepping MTU up or snapping back on blackhole).
func (f *Framer) SetEffectiveMSS(effMSS int) error {
	if effMSS <= TotalOverhead || effMSS > MaxRecordWireLen {
		return fmt.Errorf("record: invalid effective MSS %d (must be in (%d, %d])", effMSS, TotalOverhead, MaxRecordWireLen)
	}
	f.effectiveMSS.Store(int32(effMSS))
	return nil
}

// MaxPayloadSize returns the maximum payload size that fits in one TCP segment.
func (f *Framer) MaxPayloadSize() int {
	return int(f.effectiveMSS.Load()) - TotalOverhead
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
	return f.sealIntoInternal(nil, kcpPayload, 0, 0, false)
}

// SealInto encrypts payload into dst (reusing dst's backing array with 0 allocations
// whenever cap(dst) >= len(payload)+TotalOverhead+padLen) and returns the sealed TLS 1.3
// Application Data record slice and its bound 32-bit TCP sequence number.
func (f *Framer) SealInto(dst, payload []byte) (wireRecord []byte, recSeq uint32, err error) {
	return f.sealIntoInternal(dst, payload, 0, 0, false)
}

// SealDatagram encrypts an unreliable UDP bypass datagram payload with FlagDatagram set.
func (f *Framer) SealDatagram(payload []byte) (wireRecord []byte, recSeq uint32, err error) {
	return f.sealIntoInternal(nil, payload, FlagDatagram, 0, false)
}

// SealDatagramInto is the zero-allocation buffer-reusing variant of SealDatagram.
func (f *Framer) SealDatagramInto(dst, payload []byte) (wireRecord []byte, recSeq uint32, err error) {
	return f.sealIntoInternal(dst, payload, FlagDatagram, 0, false)
}

// SealProbe encrypts an in-band PLPMTUD probe payload with FlagProbe set, padded to
// exact targetWireLen bytes (allowing probing up to MaxRecordWireLen independent of
// the current lower EffectiveMSS ceiling).
func (f *Framer) SealProbe(payload []byte, targetWireLen int) (wireRecord []byte, recSeq uint32, err error) {
	return f.sealIntoInternal(nil, payload, FlagProbe, targetWireLen, true)
}

// SealProbeAck encrypts an in-band PLPMTUD probe acknowledgement with FlagProbeAck set.
// Probe ACKs are intentionally small and unpadded so they are never blackholed by MTU limits.
func (f *Framer) SealProbeAck(payload []byte) (wireRecord []byte, recSeq uint32, err error) {
	return f.sealIntoInternal(nil, payload, FlagProbeAck, 0, false)
}

func (f *Framer) sealIntoInternal(dst, payload []byte, extraFlags byte, targetWireLen int, allowProbeSize bool) (wireRecord []byte, recSeq uint32, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	effMSS := int(f.effectiveMSS.Load())
	if allowProbeSize && targetWireLen > effMSS {
		if targetWireLen > MaxRecordWireLen {
			return nil, 0, fmt.Errorf("%w: probe wire len=%d max=%d", ErrPayloadTooLarge, targetWireLen, MaxRecordWireLen)
		}
		effMSS = targetWireLen
	}

	maxPayload := effMSS - TotalOverhead
	if len(payload) > maxPayload || len(payload) > 0xFFFF {
		return nil, 0, fmt.Errorf("%w: payload=%d max=%d", ErrPayloadTooLarge, len(payload), maxPayload)
	}

	isCover := len(payload) == 0 && extraFlags == 0
	availPad := maxPayload - len(payload)
	padLen := 0

	if targetWireLen > 0 {
		needed := targetWireLen - (len(payload) + TotalOverhead)
		if needed < 0 {
			return nil, 0, fmt.Errorf("%w: targetWireLen=%d < min=%d", ErrPayloadTooLarge, targetWireLen, len(payload)+TotalOverhead)
		}
		if needed > availPad {
			return nil, 0, fmt.Errorf("%w: targetWireLen=%d > effMSS=%d", ErrPayloadTooLarge, targetWireLen, effMSS)
		}
		padLen = needed
	} else if extraFlags&FlagProbeAck == 0 && int(f.pktCount) < f.initPadPkts && f.padMax > 0 && availPad > 0 {
		padLen = f.fastRandRangeLocked(f.padMin, f.padMax)
		if padLen > availPad {
			padLen = availPad
		}
	} else if extraFlags&(FlagProbe|FlagProbeAck) == 0 && len(payload) > 0 && len(payload) < ControlPadThreshold && f.controlPadMax > 0 && availPad > 0 {
		// Smart Control Padding: smear Packet Length Distribution (PLD) of small (<256B)
		// ACK/control/interactive packets without ever padding full-MTU bulk packets!
		minP := ControlPadMinBytes
		if f.controlPadMax < minP {
			minP = f.controlPadMax
		}
		padLen = f.fastRandRangeLocked(minP, f.controlPadMax)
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
		padLen = f.fastRandRangeLocked(minC, maxC)
		if padLen == 0 {
			padLen = defaultCoverPadBytes
		}
		if padLen > availPad {
			padLen = availPad
		}
	}

	plainLen := InnerHeaderLen + len(payload) + padLen
	cipherLen := plainLen + AEADTagLen
	if cipherLen > MaxCiphertextLen {
		return nil, 0, fmt.Errorf("%w: ciphertext=%d max=%d", ErrPayloadTooLarge, cipherLen, MaxCiphertextLen)
	}

	if cap(f.plainScratch) < plainLen {
		f.plainScratch = make([]byte, plainLen)
	}
	plain := f.plainScratch[:plainLen]

	flags := extraFlags
	if padLen > 0 {
		flags |= FlagPadded
	}
	if isCover {
		flags |= FlagCover
	}
	plain[0] = flags
	binary.BigEndian.PutUint16(plain[1:3], uint16(len(payload)))
	copy(plain[3:], payload)
	if padLen > 0 {
		// Padding is encrypted under AEAD (IND-CPA indistinguishable from uniform random on wire);
		// clearing avoids CSPRNG syscall overhead and keeps SealInto at 0 heap allocs/op.
		clear(plain[3+len(payload):])
	}

	totalWireLen := RecordHeaderLen + cipherLen
	var wire []byte
	if cap(dst) >= totalWireLen {
		wire = dst[:totalWireLen]
	} else {
		wire = make([]byte, totalWireLen)
	}
	wire[0] = RecordTypeAppData
	wire[1] = TLSVersionMajor
	wire[2] = TLSVersionMinor
	binary.BigEndian.PutUint16(wire[3:5], uint16(cipherLen))

	recordExtSeq := f.extSeq
	writeNonce(&f.nonceBuf, f.dir, recordExtSeq)
	f.aead.Seal(wire[RecordHeaderLen:RecordHeaderLen], f.nonceBuf[:], plain, wire[0:RecordHeaderLen])

	f.extSeq += uint64(totalWireLen)
	f.pktCount++
	return wire, uint32(recordExtSeq), nil
}

// SealCover creates a valid authenticated cover/padding record (payloadLen == 0).
func (f *Framer) SealCover() ([]byte, uint32, error) {
	return f.Seal(nil)
}

// SealCoalesced seals 2+ outbound payloads into a single multi-segment TLS 1.3 Application Data
// record (17 03 03 <totalLen>) with FlagCoalesced, matching real HTTPS burst record distributions.
func (f *Framer) SealCoalesced(payloads [][]byte) (wireRecord []byte, recSeq uint32, err error) {
	return f.SealCoalescedInto(nil, payloads)
}

// SealCoalescedInto is the buffer-reusing variant of SealCoalesced.
func (f *Framer) SealCoalescedInto(dst []byte, payloads [][]byte) (wireRecord []byte, recSeq uint32, err error) {
	if len(payloads) < 2 {
		return nil, 0, errors.New("record: SealCoalesced requires at least 2 payloads")
	}

	totalInner := 0
	for _, p := range payloads {
		if len(p) == 0 || len(p) > 0xFFFF {
			return nil, 0, fmt.Errorf("%w: invalid coalesced subpacket len=%d", ErrPayloadTooLarge, len(p))
		}
		totalInner += 2 + len(p)
	}
	if totalInner > 0xFFFF {
		return nil, 0, fmt.Errorf("%w: coalesced inner=%d exceeds uint16", ErrPayloadTooLarge, totalInner)
	}

	plainLen := InnerHeaderLen + totalInner
	cipherLen := plainLen + AEADTagLen
	if cipherLen > MaxCiphertextLen {
		return nil, 0, fmt.Errorf("%w: coalesced ciphertext=%d max=%d", ErrPayloadTooLarge, cipherLen, MaxCiphertextLen)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if cap(f.plainScratch) < plainLen {
		f.plainScratch = make([]byte, plainLen)
	}
	plain := f.plainScratch[:plainLen]
	plain[0] = FlagCoalesced
	binary.BigEndian.PutUint16(plain[1:3], uint16(totalInner))
	off := InnerHeaderLen
	for _, p := range payloads {
		binary.BigEndian.PutUint16(plain[off:off+2], uint16(len(p)))
		off += 2
		copy(plain[off:], p)
		off += len(p)
	}

	totalWireLen := RecordHeaderLen + cipherLen
	var wire []byte
	if cap(dst) >= totalWireLen {
		wire = dst[:totalWireLen]
	} else {
		wire = make([]byte, totalWireLen)
	}
	wire[0] = RecordTypeAppData
	wire[1] = TLSVersionMajor
	wire[2] = TLSVersionMinor
	binary.BigEndian.PutUint16(wire[3:5], uint16(cipherLen))

	recordExtSeq := f.extSeq
	writeNonce(&f.nonceBuf, f.dir, recordExtSeq)
	f.aead.Seal(wire[RecordHeaderLen:RecordHeaderLen], f.nonceBuf[:], plain, wire[0:RecordHeaderLen])

	f.extSeq += uint64(totalWireLen)
	f.pktCount++
	return wire, uint32(recordExtSeq), nil
}

func (f *Framer) fastRandRangeLocked(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	// xorshift64* seeded from crypto/rand at NewFramer: 0 syscalls, 0 allocations.
	x := f.prngState
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	f.prngState = x
	v := x * 0x2545F4914F6CDD1D
	span := uint64(maxVal - minVal + 1)
	return minVal + int(v%span)
}

// DeframerOptions configures RX GRO-safe zero-HoL record parsing & AEAD verification.
type DeframerOptions struct {
	Key        [32]byte
	Cipher     string // "" or "chacha20poly1305" (default), or "aes128gcm"
	Direction  byte   // Expected sender direction (DirClientToServer or DirServerToClient)
	InitialSeq uint32 // Exact TCP RcvNxt at Data Mode handoff
}

// DeframerStats tracks RX record parsing outcomes for diagnostics and testing.
type DeframerStats struct {
	RecordsDecoded   uint64
	CoalescedDecoded uint64
	CoverDropped     uint64
	AuthFailures     uint64
	MalformedDrops   uint64
	SplitResets      uint64
}

// Deframer parses TLS 1.3 Application Data records from arbitrary (possibly GRO-coalesced,
// reordered, lossy, or middlebox-split) TCP segment payloads with zero Head-of-Line blocking.
type Deframer struct {
	mu sync.Mutex

	aead       cipher.AEAD
	cipherName string
	dir        byte
	maxExtSeq  uint64

	// Small bounded remainder buffer for a single record split across contiguous TCP segments.
	remBuf             []byte
	remStartSeq        uint32
	remExpectedNextSeq uint32

	plainScratch []byte
	stats        DeframerStats
}

// NewDeframer constructs a GRO-safe, zero-HoL RX record deframer.
func NewDeframer(opts DeframerOptions) (*Deframer, error) {
	if opts.Direction != DirClientToServer && opts.Direction != DirServerToClient {
		return nil, ErrInvalidDirection
	}
	aead, cipherName, err := newAEAD(opts.Cipher, opts.Key)
	if err != nil {
		return nil, err
	}
	return &Deframer{
		aead:       aead,
		cipherName: cipherName,
		dir:        opts.Direction,
		maxExtSeq:  uint64(opts.InitialSeq),
	}, nil
}

// Cipher returns the normalized AEAD cipher name used by this Deframer.
func (d *Deframer) Cipher() string {
	return d.cipherName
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
// all authenticated standard KCP payloads decoded from it immediately (dropping cover
// records and non-KCP control/datagram flags without blocking).
func (d *Deframer) Feed(segSeq uint32, tcpPayload []byte) [][]byte {
	recs := d.FeedRecords(segSeq, tcpPayload)
	if len(recs) == 0 {
		return nil
	}
	var out [][]byte
	for _, r := range recs {
		if r.Flags&(FlagDatagram|FlagProbe|FlagProbeAck) != 0 {
			continue
		}
		if len(r.Payload) > 0 {
			out = append(out, r.Payload)
		}
	}
	return out
}

// FeedRecords processes an incoming TCP segment payload starting at segSeq and returns
// all authenticated non-cover records (KCP, FlagDatagram, FlagProbe, FlagProbeAck) with
// their flags and wire record lengths preserved.
func (d *Deframer) FeedRecords(segSeq uint32, tcpPayload []byte) []DecodedRecord {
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

	var out []DecodedRecord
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

		plainCap := recLen - AEADTagLen
		if cap(d.plainScratch) < plainCap {
			d.plainScratch = make([]byte, plainCap)
		}
		plaintext, err := d.aead.Open(d.plainScratch[:0], nonce[:], ciphertext, aad)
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

		flags := plaintext[0]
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
		if flags&FlagCoalesced != 0 {
			d.stats.CoalescedDecoded++
			inner := plaintext[InnerHeaderLen : InnerHeaderLen+payloadLen]
			subOff := 0
			subFlags := flags &^ FlagCoalesced
			for subOff < len(inner) {
				if subOff+2 > len(inner) {
					d.stats.MalformedDrops++
					break
				}
				subLen := int(binary.BigEndian.Uint16(inner[subOff : subOff+2]))
				subOff += 2
				if subLen == 0 || subOff+subLen > len(inner) {
					d.stats.MalformedDrops++
					break
				}
				pkt := make([]byte, subLen)
				copy(pkt, inner[subOff:subOff+subLen])
				subOff += subLen
				out = append(out, DecodedRecord{
					Flags:   subFlags,
					Payload: pkt,
					WireLen: totalRecLen,
				})
			}
		} else {
			isControlOrDatagram := flags&(FlagDatagram|FlagProbe|FlagProbeAck) != 0
			if payloadLen == 0 && !isControlOrDatagram {
				d.stats.CoverDropped++
			} else {
				var pkt []byte
				if payloadLen > 0 {
					pkt = make([]byte, payloadLen)
					copy(pkt, plaintext[InnerHeaderLen:InnerHeaderLen+payloadLen])
				}
				out = append(out, DecodedRecord{
					Flags:   flags,
					Payload: pkt,
					WireLen: totalRecLen,
				})
			}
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

func makeNonce(dir byte, extSeq uint64) [AEADNonceLen]byte {
	var nonce [AEADNonceLen]byte
	writeNonce(&nonce, dir, extSeq)
	return nonce
}

func writeNonce(nonce *[AEADNonceLen]byte, dir byte, extSeq uint64) {
	nonce[0] = dir
	nonce[1] = 0
	nonce[2] = 0
	nonce[3] = 0
	binary.BigEndian.PutUint64(nonce[4:12], extSeq)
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
