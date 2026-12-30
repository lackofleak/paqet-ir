package desync

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"paqet/internal/stealth/tcpstate"
)

const (
	StrategyNone          = "none"
	StrategyAuto          = "auto"
	StrategySplitDisorder = "split_disorder"
	StrategyTTLPoison     = "ttl_poison"
	StrategyCustomFlags   = "custom_flags"

	PoisonModeTTL    = "ttl"
	PoisonModeBadSum = "badsum"

	DefaultPoisonTTL uint8 = 5
	MinPoisonTTL     uint8 = 1
	MaxPoisonTTL     uint8 = 16
	DefaultDecoySNI        = "www.example.org"
)

// Config configures a raw-packet anti-DPI desync Strategy.
type Config struct {
	Strategy     string   // "none", "split_disorder", "ttl_poison", "custom_flags" (or "auto" resolved by Auto-Puncher)
	PoisonTTL    uint8    // 1..16 (default 5)
	PoisonMode   string   // "ttl" (default) or "badsum"
	SplitOffset  int      // 0 = auto-SNI split; >0 = explicit byte offset within ClientHello
	FlagSchedule []string // e.g., ["PA", "A", "FPA", "PA+ECE"]
	TargetSNI    string   // optional target SNI hint for splitting multi-segment PQ ClientHello continuations
	DecoySNI     string   // optional benign SNI for ttl_poison decoy ClientHello
}

// Strategy transforms outgoing raw TCP segments prior to RawTransport.Send / SendBatch.
type Strategy interface {
	// Name returns the canonical strategy name.
	Name() string
	// TransformHandshake transforms a single outgoing handshake segment into one or more
	// raw TCP segments in exact wire transmission order.
	TransformHandshake(seg tcpstate.Segment) []tcpstate.Segment
	// TransformData transforms an outgoing Data Mode (or stateless_psk) segment in place.
	TransformData(seg tcpstate.Segment) tcpstate.Segment
	// AffectsData reports whether TransformData modifies outgoing Data Mode segments.
	// Callers on the Data Mode hot path can skip TransformData entirely when false (0 overhead).
	AffectsData() bool
}

// New constructs a concrete Strategy from cfg.
// Empty strategy or "none" returns a zero-overhead pass-through strategy.
func New(cfg Config) (Strategy, error) {
	name := strings.ToLower(strings.TrimSpace(cfg.Strategy))
	if name == "" || name == StrategyNone {
		return noneStrategy{}, nil
	}

	switch name {
	case StrategySplitDisorder:
		if cfg.SplitOffset < 0 {
			return nil, fmt.Errorf("desync: split_offset must be >= 0 (got %d)", cfg.SplitOffset)
		}
		var targetSNI []byte
		if s := strings.TrimSpace(cfg.TargetSNI); s != "" {
			targetSNI = []byte(s)
		}
		return &splitDisorderStrategy{
			splitOffset: cfg.SplitOffset,
			targetSNI:   targetSNI,
		}, nil

	case StrategyTTLPoison:
		ttl := cfg.PoisonTTL
		if ttl == 0 {
			ttl = DefaultPoisonTTL
		}
		if ttl < MinPoisonTTL || ttl > MaxPoisonTTL {
			return nil, fmt.Errorf("desync: poison_ttl must be in [%d, %d] (got %d)", MinPoisonTTL, MaxPoisonTTL, ttl)
		}
		pm := strings.ToLower(strings.TrimSpace(cfg.PoisonMode))
		if pm == "" {
			pm = PoisonModeTTL
		}
		if pm != PoisonModeTTL && pm != PoisonModeBadSum {
			return nil, fmt.Errorf("desync: poison_mode must be %q or %q (got %q)", PoisonModeTTL, PoisonModeBadSum, cfg.PoisonMode)
		}
		decoySNI := strings.TrimSpace(cfg.DecoySNI)
		if decoySNI == "" {
			decoySNI = DefaultDecoySNI
		}
		return &ttlPoisonStrategy{
			poisonTTL:    ttl,
			poisonMode:   pm,
			decoyPayload: BuildDecoyClientHello(decoySNI),
		}, nil

	case StrategyCustomFlags:
		specs := cfg.FlagSchedule
		if len(specs) == 0 {
			// Default blackout survival schedule: pure ACK carrying payload (bypasses PA-only and PSH+ACK filters).
			specs = []string{"A"}
		}
		parsed := make([]tcpstate.TCPFlags, 0, len(specs))
		for _, spec := range specs {
			f, err := ParseTCPFlags(spec)
			if err != nil {
				return nil, fmt.Errorf("desync: flag_schedule entry %q: %w", spec, err)
			}
			parsed = append(parsed, f)
		}
		return &customFlagsStrategy{
			schedule: parsed,
		}, nil

	default:
		return nil, fmt.Errorf("desync: unsupported strategy %q", cfg.Strategy)
	}
}

// Compose chains multiple strategies in order so handshake and data transforms compose cleanly.
func Compose(strategies ...Strategy) Strategy {
	active := make([]Strategy, 0, len(strategies))
	for _, s := range strategies {
		if s == nil || s.Name() == StrategyNone {
			continue
		}
		active = append(active, s)
	}
	if len(active) == 0 {
		return noneStrategy{}
	}
	if len(active) == 1 {
		return active[0]
	}
	affectsData := false
	names := make([]string, len(active))
	for i, s := range active {
		names[i] = s.Name()
		if s.AffectsData() {
			affectsData = true
		}
	}
	return &composedStrategy{
		name:        strings.Join(names, "+"),
		stages:      active,
		affectsData: affectsData,
	}
}

type composedStrategy struct {
	name        string
	stages      []Strategy
	affectsData bool
}

func (c *composedStrategy) Name() string      { return c.name }
func (c *composedStrategy) AffectsData() bool { return c.affectsData }

func (c *composedStrategy) TransformHandshake(seg tcpstate.Segment) []tcpstate.Segment {
	cur := []tcpstate.Segment{seg}
	for _, st := range c.stages {
		next := make([]tcpstate.Segment, 0, len(cur))
		for _, s := range cur {
			next = append(next, st.TransformHandshake(s)...)
		}
		cur = next
	}
	return cur
}

func (c *composedStrategy) TransformData(seg tcpstate.Segment) tcpstate.Segment {
	if !c.affectsData {
		return seg
	}
	for _, st := range c.stages {
		if st.AffectsData() {
			seg = st.TransformData(seg)
		}
	}
	return seg
}

// noneStrategy is the zero-overhead pass-through default.
type noneStrategy struct{}

func (noneStrategy) Name() string                                        { return StrategyNone }
func (noneStrategy) AffectsData() bool                                   { return false }
func (noneStrategy) TransformHandshake(seg tcpstate.Segment) []tcpstate.Segment { return []tcpstate.Segment{seg} }
func (noneStrategy) TransformData(seg tcpstate.Segment) tcpstate.Segment { return seg }

// splitDisorderStrategy splits an outgoing TLS ClientHello (including multi-segment
// post-quantum ClientHellos like Chrome X25519MLKEM768) across its SNI extension
// (or at splitOffset) into 2-3 raw TCP segments and emits them out-of-order (higher Seq first).
type splitDisorderStrategy struct {
	splitOffset int
	targetSNI   []byte

	mu                 sync.Mutex
	hasClientHelloSpan bool
	clientHelloEndSeq  uint32
}

func (*splitDisorderStrategy) Name() string                                   { return StrategySplitDisorder }
func (*splitDisorderStrategy) AffectsData() bool                              { return false }
func (*splitDisorderStrategy) TransformData(seg tcpstate.Segment) tcpstate.Segment { return seg }

func (s *splitDisorderStrategy) TransformHandshake(seg tcpstate.Segment) []tcpstate.Segment {
	if len(seg.Payload) < 2 || seg.Flags.SYN || seg.Flags.RST || seg.Flags.FIN {
		return []tcpstate.Segment{seg}
	}

	payload := seg.Payload
	n := len(payload)

	isCH := IsTLSClientHello(payload)
	isCHContinuation := false
	if isCH {
		recLen := int(binary.BigEndian.Uint16(payload[3:5]))
		totalRecLen := 5 + recLen
		if totalRecLen > n {
			s.mu.Lock()
			s.hasClientHelloSpan = true
			s.clientHelloEndSeq = seg.Seq + uint32(totalRecLen)
			s.mu.Unlock()
		}
	} else {
		s.mu.Lock()
		if s.hasClientHelloSpan && tcpstate.SeqBefore(seg.Seq, s.clientHelloEndSeq) {
			isCHContinuation = true
		}
		s.mu.Unlock()
	}

	if !isCH && !isCHContinuation {
		return []tcpstate.Segment{seg}
	}

	var cuts []int
	if isCH && s.splitOffset > 0 && s.splitOffset < n {
		cuts = []int{0, s.splitOffset, n}
	} else if sniStart, sniEnd, ok := s.locateSNI(payload, isCH); ok && sniEnd-sniStart >= 2 {
		sniLen := sniEnd - sniStart
		if sniLen >= 6 {
			c1 := sniStart + sniLen/3
			c2 := sniStart + (2*sniLen)/3
			if c1 > 0 && c2 > c1 && c2 < n {
				cuts = []int{0, c1, c2, n}
			}
		}
		if len(cuts) == 0 {
			mid := sniStart + sniLen/2
			if mid > 0 && mid < n {
				cuts = []int{0, mid, n}
			}
		}
	}
	if len(cuts) == 0 {
		cuts = []int{0, n / 2, n}
	}

	numChunks := len(cuts) - 1
	chunks := make([]tcpstate.Segment, numChunks)
	for i := 0; i < numChunks; i++ {
		start, end := cuts[i], cuts[i+1]
		chunk := seg
		chunk.Seq = seg.Seq + uint32(start)
		chunk.Payload = make([]byte, end-start)
		copy(chunk.Payload, payload[start:end])
		// Only the final logical chunk carries PSH, matching real TCP segmentation.
		chunk.Flags.PSH = (i == numChunks-1) && seg.Flags.PSH
		chunks[i] = chunk
	}

	// Emit out-of-order: highest Seq first down to Seq+0 last so stateless/shallow DPI
	// fails to match the split SNI while tcpstate.HandshakeConn reassembles with 0 extra RTT.
	out := make([]tcpstate.Segment, numChunks)
	for i := 0; i < numChunks; i++ {
		c := chunks[numChunks-1-i]
		c.IPv4ID = seg.IPv4ID + uint16(i)
		out[i] = c
	}
	return out
}

func (s *splitDisorderStrategy) locateSNI(payload []byte, isCH bool) (int, int, bool) {
	if isCH {
		if start, end, ok := FindTLSClientHelloSNIOffset(payload); ok {
			return start, end, true
		}
	}
	if len(s.targetSNI) >= 2 {
		if idx := indexBytes(payload, s.targetSNI); idx >= 0 {
			return idx, idx + len(s.targetSNI), true
		}
	}
	return 0, 0, false
}

func indexBytes(haystack, needle []byte) int {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return -1
	}
	limit := len(haystack) - len(needle)
	for i := 0; i <= limit; i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// ttlPoisonStrategy injects a decoy ClientHello with low TTL/HopLimit (or corrupted TCP checksum)
// immediately before the real ClientHello at the same TCP sequence number.
type ttlPoisonStrategy struct {
	poisonTTL    uint8
	poisonMode   string
	decoyPayload []byte
}

func (*ttlPoisonStrategy) Name() string                                   { return StrategyTTLPoison }
func (*ttlPoisonStrategy) AffectsData() bool                              { return false }
func (*ttlPoisonStrategy) TransformData(seg tcpstate.Segment) tcpstate.Segment { return seg }

func (s *ttlPoisonStrategy) TransformHandshake(seg tcpstate.Segment) []tcpstate.Segment {
	if len(seg.Payload) == 0 || seg.Flags.SYN || seg.Flags.RST || seg.Flags.FIN || !IsTLSClientHello(seg.Payload) {
		return []tcpstate.Segment{seg}
	}

	decoy := seg
	decoy.Payload = make([]byte, len(s.decoyPayload))
	copy(decoy.Payload, s.decoyPayload)
	decoy.Flags = tcpstate.TCPFlags{PSH: true, ACK: true}
	decoy.Seq = seg.Seq
	decoy.Ack = seg.Ack
	if s.poisonMode == PoisonModeBadSum {
		decoy.CorruptTCPChecksum = true
	} else {
		decoy.IPv4TTL = s.poisonTTL
		decoy.IPv6HopLim = s.poisonTTL
		decoy.CorruptTCPChecksum = false
	}

	realSeg := seg.Clone()
	realSeg.IPv4ID = seg.IPv4ID + 1
	realSeg.CorruptTCPChecksum = false

	return []tcpstate.Segment{decoy, realSeg}
}

// customFlagsStrategy deterministically rotates outgoing Data Mode TCP header flags
// through a configured schedule (e.g., PA, A, FPA, PA+ECE) to survive PA-filtering blackouts.
type customFlagsStrategy struct {
	schedule []tcpstate.TCPFlags
	counter  atomic.Uint64
}

func (*customFlagsStrategy) Name() string                                       { return StrategyCustomFlags }
func (*customFlagsStrategy) AffectsData() bool                                  { return true }
func (*customFlagsStrategy) TransformHandshake(seg tcpstate.Segment) []tcpstate.Segment { return []tcpstate.Segment{seg} }

func (s *customFlagsStrategy) TransformData(seg tcpstate.Segment) tcpstate.Segment {
	if len(seg.Payload) == 0 || seg.Flags.SYN || seg.Flags.RST || len(s.schedule) == 0 {
		return seg
	}
	idx := s.counter.Add(1) - 1
	seg.Flags = s.schedule[idx%uint64(len(s.schedule))]
	return seg
}

// ParseTCPFlags parses a concise or '+'-delimited TCP data flag specification such as
// "PA", "A", "FPA", "PA+ECE", "A+ECE", or "FIN+PSH+ACK".
// SYN and RST are forbidden in data flag schedules, and ACK must be set.
func ParseTCPFlags(spec string) (tcpstate.TCPFlags, error) {
	raw := strings.ToUpper(strings.TrimSpace(spec))
	if raw == "" {
		return tcpstate.TCPFlags{}, errors.New("empty TCP flag specification")
	}

	var f tcpstate.TCPFlags
	parts := strings.Split(raw, "+")
	for _, part := range parts {
		tok := strings.TrimSpace(part)
		if tok == "" {
			return tcpstate.TCPFlags{}, fmt.Errorf("empty flag token in %q", spec)
		}
		switch tok {
		case "FIN":
			f.FIN = true
		case "SYN":
			f.SYN = true
		case "RST":
			f.RST = true
		case "PSH":
			f.PSH = true
		case "ACK":
			f.ACK = true
		case "URG":
			f.URG = true
		case "ECE":
			f.ECE = true
		case "CWR":
			f.CWR = true
		case "NS":
			f.NS = true
		default:
			for _, ch := range tok {
				switch ch {
				case 'F':
					f.FIN = true
				case 'S':
					f.SYN = true
				case 'R':
					f.RST = true
				case 'P':
					f.PSH = true
				case 'A':
					f.ACK = true
				case 'U':
					f.URG = true
				case 'E':
					f.ECE = true
				case 'C':
					f.CWR = true
				case 'N':
					f.NS = true
				default:
					return tcpstate.TCPFlags{}, fmt.Errorf("unknown TCP flag %q in %q", string(ch), spec)
				}
			}
		}
	}

	if f.SYN || f.RST {
		return tcpstate.TCPFlags{}, fmt.Errorf("SYN and RST are forbidden in custom_flags schedule (%q)", spec)
	}
	if !f.ACK {
		return tcpstate.TCPFlags{}, fmt.Errorf("custom_flags schedule entry %q must include ACK", spec)
	}
	return f, nil
}

// IsTLSClientHello reports whether payload begins with a TLS Handshake record carrying a ClientHello.
func IsTLSClientHello(payload []byte) bool {
	if len(payload) < 44 {
		return false
	}
	// TLS Record Header: ContentType=0x16 (Handshake), LegacyVersion=0x03xx, HandshakeType=0x01 (ClientHello).
	return payload[0] == 0x16 && payload[1] == 0x03 && payload[5] == 0x01
}

// FindTLSClientHelloSNIOffset parses a TLS ClientHello record and returns the exact byte range
// [start, end) of the server_name (SNI) hostname inside payload.
func FindTLSClientHelloSNIOffset(payload []byte) (start, end int, ok bool) {
	if !IsTLSClientHello(payload) {
		return 0, 0, false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	recEnd := 5 + recLen
	if recEnd > len(payload) {
		recEnd = len(payload)
	}
	// Handshake header: type(1) + len(3) + client_version(2) + random(32) = 38 bytes after record header.
	pos := 5 + 4 + 2 + 32
	if pos >= recEnd {
		return 0, 0, false
	}

	// Session ID
	sidLen := int(payload[pos])
	pos += 1 + sidLen
	if pos+2 > recEnd {
		return 0, 0, false
	}

	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > recEnd {
		return 0, 0, false
	}

	// Compression Methods
	compLen := int(payload[pos])
	pos += 1 + compLen
	if pos+2 > recEnd {
		return 0, 0, false
	}

	// Extensions
	extTotal := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > recEnd {
		extEnd = recEnd
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(payload[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(payload[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return 0, 0, false
		}
		if extType == 0x0000 { // server_name (SNI)
			// server_name_list: listLen(2) + nameType(1) + nameLen(2) + hostName(nameLen)
			if extLen < 5 {
				return 0, 0, false
			}
			nameType := payload[pos+2]
			nameLen := int(binary.BigEndian.Uint16(payload[pos+3 : pos+5]))
			hostStart := pos + 5
			hostEnd := hostStart + nameLen
			if nameType == 0x00 && nameLen > 0 && hostEnd <= pos+extLen {
				return hostStart, hostEnd, true
			}
			return 0, 0, false
		}
		pos += extLen
	}
	return 0, 0, false
}

// BuildDecoyClientHello constructs a well-formed TLS 1.3 ClientHello wire record advertising
// a benign decoySNI, used by ttl_poison to poison intermediate DPI flow trackers.
func BuildDecoyClientHello(decoySNI string) []byte {
	sni := strings.TrimSpace(decoySNI)
	if sni == "" {
		sni = DefaultDecoySNI
	}
	if len(sni) > 253 {
		sni = sni[:253]
	}

	// SNI extension (0x0000)
	sniBytes := []byte(sni)
	sniListLen := 1 + 2 + len(sniBytes)
	sniExt := make([]byte, 4+2+sniListLen)
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(2+sniListLen))
	binary.BigEndian.PutUint16(sniExt[4:6], uint16(sniListLen))
	sniExt[6] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(sniBytes)))
	copy(sniExt[9:], sniBytes)

	// supported_versions extension (0x002b): TLS 1.3 (0x0304)
	svExt := []byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04}

	exts := make([]byte, 0, len(sniExt)+len(svExt))
	exts = append(exts, sniExt...)
	exts = append(exts, svExt...)

	var rnd [32]byte
	_, _ = rand.Read(rnd[:])

	// ClientHello body: version(2) + random(32) + sidLen(1) + csLen(2)+cs(4) + compLen(1)+comp(1) + extLen(2)+exts
	bodyLen := 2 + 32 + 1 + 2 + 4 + 1 + 1 + 2 + len(exts)
	hsLen := 4 + bodyLen
	out := make([]byte, 5+hsLen)

	// TLS Record header
	out[0] = 0x16 // Handshake
	out[1] = 0x03
	out[2] = 0x01 // TLS 1.0 record layer legacy version
	binary.BigEndian.PutUint16(out[3:5], uint16(hsLen))

	// Handshake header
	out[5] = 0x01 // ClientHello
	out[6] = byte(bodyLen >> 16)
	out[7] = byte(bodyLen >> 8)
	out[8] = byte(bodyLen)

	pos := 9
	out[pos] = 0x03
	out[pos+1] = 0x03 // TLS 1.2 legacy client_version
	pos += 2
	copy(out[pos:pos+32], rnd[:])
	pos += 32
	out[pos] = 0x00 // empty session_id
	pos++
	binary.BigEndian.PutUint16(out[pos:pos+2], 4) // 2 TLS 1.3 cipher suites
	pos += 2
	out[pos], out[pos+1] = 0x13, 0x01 // TLS_AES_128_GCM_SHA256
	out[pos+2], out[pos+3] = 0x13, 0x03 // TLS_CHACHA20_POLY1305_SHA256
	pos += 4
	out[pos] = 0x01   // 1 compression method
	out[pos+1] = 0x00 // null compression
	pos += 2
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(exts)))
	pos += 2
	copy(out[pos:], exts)

	return out
}
