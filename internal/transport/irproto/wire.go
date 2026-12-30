package irproto

import (
	"encoding/binary"
	"errors"
)

const (
	protoVersion byte = 0x20 // Upper nibble = version 2

	// Packet header flags (lower nibble of byte 0).
	pktFlagAckEliciting byte = 0x01
	pktFlagHasFEC       byte = 0x02

	basePktHeaderLen = 6  // [VerFlags:1][PathID:1][PacketNum:4]
	fecTagLen        = 4  // [GroupID:2][ShardIdx:1][K_M:1]
	fecShardPrefix   = 6  // In-memory FEC shard prefix: [PktNum:4][BodyLen:2]
	fecParityHdrLen  = 6  // [FrameType:1][GroupID:2][ParityIdx:1][K:1][M:1]
	fecSizeReserve   = 18 // Max bytes reserved so parity packet (6+6+6+body) <= maxPacketSize

	// Frame types inside an irproto packet body.
	frameTypeAck           byte = 0x02
	frameTypeMaxData       byte = 0x03
	frameTypeMaxStreamData byte = 0x04
	frameTypeStreamReset   byte = 0x05
	frameTypeFECParity     byte = 0x06
	frameTypeConnClose     byte = 0x07
	frameTypePing          byte = 0x08
	frameTypePathAttach    byte = 0x09
	frameTypePathAck       byte = 0x0A

	// Multipath constants (PathID reuses byte[1] in basePktHeaderLen — 0 extra header bytes).
	MaxPaths           = 8
	pathAuthTagLen     = 16
	pathAuthFrameBody  = 1 + 8 + pathAuthTagLen // [PathID:1][SessionID:8][HMACTag:16]
	pathAuthFrameTotal = 1 + pathAuthFrameBody  // [FrameType:1] + body = 26 bytes

	// Stream data frame: 0x10 | flags (bit0 = FIN, bit1 = HAS_LEN).
	frameTypeStreamBase   byte = 0x10
	frameTypeStreamMask   byte = 0xFC
	frameStreamFlagFIN    byte = 0x01
	frameStreamFlagHasLen byte = 0x02

	maxVarint1 = (1 << 6) - 1
	maxVarint2 = (1 << 14) - 1
	maxVarint4 = (1 << 30) - 1
	maxVarint8 = (1 << 62) - 1
)

var (
	ErrMalformedPacket = errors.New("irproto: malformed packet")
	ErrUnsupportedVer  = errors.New("irproto: unsupported protocol version")
)

type packetHeader struct {
	AckEliciting bool
	HasFEC       bool
	PathID       uint8
	PacketNum    uint32

	// Valid only when HasFEC == true.
	FECGroupID uint16
	FECShard   uint8
	FECData    uint8 // K
	FECParity  uint8 // M
}

type streamDataFrame struct {
	StreamID uint64
	Offset   uint64
	FIN      bool
	Data     []byte
}

type ackGapRange struct {
	Gap uint64
	Len uint64
}

type ackFrame struct {
	LargestAcked   uint32
	AckDelayUs     uint64
	RxLossPermille uint16 // 0..1000 raw pre-FEC wire loss per-mille
	Bitmap         uint64 // bit i => LargestAcked - 1 - i received (diff 1..64)
	ExtraBitmaps   []uint64
	ExtraRanges    []ackGapRange
}

type fecParityFrame struct {
	GroupID   uint16
	ParityIdx uint8
	DataK     uint8
	ParityM   uint8
	Payload   []byte
}

type pathAuthFrame struct {
	PathID    uint8
	SessionID uint64
	Tag       [pathAuthTagLen]byte
}

// varintLen returns the RFC 9000 variable-length integer encoding size (1, 2, 4, or 8 bytes).
func varintLen(v uint64) int {
	switch {
	case v <= maxVarint1:
		return 1
	case v <= maxVarint2:
		return 2
	case v <= maxVarint4:
		return 4
	default:
		return 8
	}
}

func appendVarint(dst []byte, v uint64) []byte {
	switch {
	case v <= maxVarint1:
		return append(dst, byte(v))
	case v <= maxVarint2:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v <= maxVarint4:
		return append(dst,
			byte(0x80|(v>>24)),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		)
	default:
		if v > maxVarint8 {
			v = maxVarint8
		}
		return append(dst,
			byte(0xC0|(v>>56)),
			byte(v>>48),
			byte(v>>40),
			byte(v>>32),
			byte(v>>24),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		)
	}
}

func readVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3F)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

func encodePacketHeader(dst []byte, h packetHeader) []byte {
	flags := protoVersion
	if h.AckEliciting {
		flags |= pktFlagAckEliciting
	}
	if h.HasFEC {
		flags |= pktFlagHasFEC
	}
	var hdr [basePktHeaderLen]byte
	hdr[0] = flags
	hdr[1] = h.PathID
	binary.BigEndian.PutUint32(hdr[2:6], h.PacketNum)
	dst = append(dst, hdr[:]...)
	if h.HasFEC {
		var ftag [fecTagLen]byte
		binary.BigEndian.PutUint16(ftag[0:2], h.FECGroupID)
		ftag[2] = h.FECShard
		ftag[3] = ((h.FECData & 0x0F) << 4) | (h.FECParity & 0x0F)
		dst = append(dst, ftag[:]...)
	}
	return dst
}

func decodePacketHeader(raw []byte) (packetHeader, int, error) {
	if len(raw) < basePktHeaderLen {
		return packetHeader{}, 0, ErrMalformedPacket
	}
	if raw[0]&0xF0 != protoVersion {
		return packetHeader{}, 0, ErrUnsupportedVer
	}
	h := packetHeader{
		AckEliciting: raw[0]&pktFlagAckEliciting != 0,
		HasFEC:       raw[0]&pktFlagHasFEC != 0,
		PathID:       raw[1],
		PacketNum:    binary.BigEndian.Uint32(raw[2:6]),
	}
	off := basePktHeaderLen
	if h.HasFEC {
		if len(raw) < off+fecTagLen {
			return packetHeader{}, 0, ErrMalformedPacket
		}
		h.FECGroupID = binary.BigEndian.Uint16(raw[off : off+2])
		h.FECShard = raw[off+2]
		h.FECData = (raw[off+3] >> 4) & 0x0F
		h.FECParity = raw[off+3] & 0x0F
		off += fecTagLen
	}
	return h, off, nil
}

func appendStreamDataFrame(dst []byte, f streamDataFrame, hasLen bool) []byte {
	ft := frameTypeStreamBase
	if f.FIN {
		ft |= frameStreamFlagFIN
	}
	if hasLen {
		ft |= frameStreamFlagHasLen
	}
	dst = append(dst, ft)
	dst = appendVarint(dst, f.StreamID)
	dst = appendVarint(dst, f.Offset)
	if hasLen {
		dst = appendVarint(dst, uint64(len(f.Data)))
	}
	dst = append(dst, f.Data...)
	return dst
}

func streamFrameOverhead(streamID, offset uint64, dataLen int, hasLen bool) int {
	n := 1 + varintLen(streamID) + varintLen(offset)
	if hasLen {
		n += varintLen(uint64(dataLen))
	}
	return n
}

func appendAckFrame(dst []byte, a ackFrame) []byte {
	dst = append(dst, frameTypeAck)
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], a.LargestAcked)
	dst = append(dst, b4[:]...)
	dst = appendVarint(dst, a.AckDelayUs)
	var b2 [2]byte
	binary.BigEndian.PutUint16(b2[:], a.RxLossPermille)
	dst = append(dst, b2[:]...)
	var b8 [8]byte
	binary.BigEndian.PutUint64(b8[:], a.Bitmap)
	dst = append(dst, b8[:]...)
	if len(a.ExtraBitmaps) > 0 {
		nWords := len(a.ExtraBitmaps)
		if nWords > 7 {
			nWords = 7
		}
		dst = append(dst, byte(0x80|nWords))
		for i := 0; i < nWords; i++ {
			binary.BigEndian.PutUint64(b8[:], a.ExtraBitmaps[i])
			dst = append(dst, b8[:]...)
		}
		return dst
	}
	extraCount := len(a.ExtraRanges)
	if extraCount > 8 {
		extraCount = 8
	}
	dst = append(dst, byte(extraCount))
	for i := 0; i < extraCount; i++ {
		dst = appendVarint(dst, a.ExtraRanges[i].Gap)
		dst = appendVarint(dst, a.ExtraRanges[i].Len)
	}
	return dst
}

func decodeAckFrame(b []byte) (ackFrame, int, bool) {
	// Minimum: LargestAcked(4) + AckDelay(>=1) + RxLoss(2) + Bitmap(8) + ExtraCount(1)
	if len(b) < 4+1+2+8+1 {
		return ackFrame{}, 0, false
	}
	var a ackFrame
	a.LargestAcked = binary.BigEndian.Uint32(b[0:4])
	off := 4
	delay, n, ok := readVarint(b[off:])
	if !ok {
		return ackFrame{}, 0, false
	}
	a.AckDelayUs = delay
	off += n
	if len(b) < off+2+8+1 {
		return ackFrame{}, 0, false
	}
	a.RxLossPermille = binary.BigEndian.Uint16(b[off : off+2])
	off += 2
	a.Bitmap = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	meta := b[off]
	off++
	if meta&0x80 != 0 {
		nWords := int(meta & 0x07)
		if len(b) < off+nWords*8 {
			return ackFrame{}, 0, false
		}
		if nWords > 0 {
			a.ExtraBitmaps = make([]uint64, nWords)
			for i := 0; i < nWords; i++ {
				a.ExtraBitmaps[i] = binary.BigEndian.Uint64(b[off : off+8])
				off += 8
			}
		}
		return a, off, true
	}
	extraCount := int(meta)
	if extraCount > 0 {
		a.ExtraRanges = make([]ackGapRange, 0, extraCount)
		for i := 0; i < extraCount; i++ {
			gap, gn, ok1 := readVarint(b[off:])
			if !ok1 {
				return ackFrame{}, 0, false
			}
			off += gn
			rlen, ln, ok2 := readVarint(b[off:])
			if !ok2 {
				return ackFrame{}, 0, false
			}
			off += ln
			a.ExtraRanges = append(a.ExtraRanges, ackGapRange{Gap: gap, Len: rlen})
		}
	}
	return a, off, true
}

func appendMaxDataFrame(dst []byte, maxData uint64) []byte {
	dst = append(dst, frameTypeMaxData)
	return appendVarint(dst, maxData)
}

func appendMaxStreamDataFrame(dst []byte, streamID, maxData uint64) []byte {
	dst = append(dst, frameTypeMaxStreamData)
	dst = appendVarint(dst, streamID)
	return appendVarint(dst, maxData)
}

func appendStreamResetFrame(dst []byte, streamID, errCode uint64) []byte {
	dst = append(dst, frameTypeStreamReset)
	dst = appendVarint(dst, streamID)
	return appendVarint(dst, errCode)
}

func appendFECParityFrame(dst []byte, f fecParityFrame) []byte {
	var hdr [fecParityHdrLen]byte
	hdr[0] = frameTypeFECParity
	binary.BigEndian.PutUint16(hdr[1:3], f.GroupID)
	hdr[3] = f.ParityIdx
	hdr[4] = f.DataK
	hdr[5] = f.ParityM
	dst = append(dst, hdr[:]...)
	dst = append(dst, f.Payload...)
	return dst
}

func appendConnCloseFrame(dst []byte, errCode uint64) []byte {
	dst = append(dst, frameTypeConnClose)
	return appendVarint(dst, errCode)
}

func appendPingFrame(dst []byte) []byte {
	return append(dst, frameTypePing)
}

func appendPathAttachFrame(dst []byte, f pathAuthFrame) []byte {
	var buf [pathAuthFrameTotal]byte
	buf[0] = frameTypePathAttach
	buf[1] = f.PathID
	binary.BigEndian.PutUint64(buf[2:10], f.SessionID)
	copy(buf[10:26], f.Tag[:])
	return append(dst, buf[:]...)
}

func appendPathAckFrame(dst []byte, f pathAuthFrame) []byte {
	var buf [pathAuthFrameTotal]byte
	buf[0] = frameTypePathAck
	buf[1] = f.PathID
	binary.BigEndian.PutUint64(buf[2:10], f.SessionID)
	copy(buf[10:26], f.Tag[:])
	return append(dst, buf[:]...)
}

func decodePathAuthFrame(b []byte) (pathAuthFrame, int, bool) {
	if len(b) < pathAuthFrameBody {
		return pathAuthFrame{}, 0, false
	}
	var f pathAuthFrame
	f.PathID = b[0]
	f.SessionID = binary.BigEndian.Uint64(b[1:9])
	copy(f.Tag[:], b[9:25])
	return f, pathAuthFrameBody, true
}
