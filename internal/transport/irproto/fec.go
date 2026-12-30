package irproto

import (
	"encoding/binary"
	"sync"

	"github.com/klauspost/reedsolomon"

	"paqet/internal/irconfig"
)

const (
	maxFECDataShards   = 15 // Encoded in 4-bit nibble inside FEC tag
	maxFECParityShards = 4
	maxActiveFECGroups = 64
)

// Cached Reed-Solomon encoders keyed by (K<<8 | M) to avoid re-creating GF(256) matrices.
var (
	rsCacheMu sync.RWMutex
	rsCache   = make(map[uint16]reedsolomon.Encoder)
)

func getRSEncoder(k, m int) (reedsolomon.Encoder, error) {
	key := uint16(k)<<8 | uint16(m)
	rsCacheMu.RLock()
	enc, ok := rsCache[key]
	rsCacheMu.RUnlock()
	if ok {
		return enc, nil
	}
	enc, err := reedsolomon.New(k, m)
	if err != nil {
		return nil, err
	}
	rsCacheMu.Lock()
	rsCache[key] = enc
	rsCacheMu.Unlock()
	return enc, nil
}

// fecController selects Adaptive FEC (K data, M parity) from rolling EWMA wire loss rate
// and transport profile with hysteresis to prevent oscillation:
//   - loss < 1.0%       -> OFF (0% parity overhead)
//   - 1.0% <= loss < 8% -> Light XOR FEC (K=10, M=1, ~10% parity; 0-RTT isolated loss recovery)
//   - loss >= 8% / rescue -> Strong RS FEC (K=6, M=2, ~33% parity; recovers 2 drops/block in 0 RTT)
type fecController struct {
	profile    string
	disabled   bool
	lossEWMA   float64
	hasSample  bool
	dataK      int
	parityM    int
	lastUpdate uint64
}

func newFECController(profile string, disableFEC bool) *fecController {
	fc := &fecController{
		profile:  profile,
		disabled: disableFEC,
	}
	if !disableFEC {
		switch profile {
		case irconfig.ProfileRescue:
			// Emergency blackout survival: start immediately in Strong RS FEC (6:2).
			fc.dataK = 6
			fc.parityM = 2
		case irconfig.ProfileGaming:
			// Low-latency gaming: start directly in Light XOR FEC (8:1).
			fc.dataK = 8
			fc.parityM = 1
		}
	}
	return fc
}

func (fc *fecController) Enabled() bool {
	return !fc.disabled && fc.dataK > 0 && fc.parityM > 0
}

func (fc *fecController) Params() (k, m int) {
	if fc.disabled {
		return 0, 0
	}
	return fc.dataK, fc.parityM
}

func (fc *fecController) Ratio() float64 {
	if !fc.Enabled() {
		return 0
	}
	return float64(fc.parityM) / float64(fc.dataK)
}

func (fc *fecController) LossRate() float64 {
	return fc.lossEWMA
}

// ObserveLoss incorporates a new loss sample in [0.0, 1.0] (from peer raw wire loss or sender loss)
// and updates (K, M) with hysteresis.
func (fc *fecController) ObserveLoss(sample float64) {
	if sample < 0 {
		sample = 0
	}
	if sample > 1 {
		sample = 1
	}
	if !fc.hasSample {
		fc.lossEWMA = sample
		fc.hasSample = true
	} else {
		fc.lossEWMA = 0.80*fc.lossEWMA + 0.20*sample
	}

	if fc.disabled {
		fc.dataK, fc.parityM = 0, 0
		return
	}

	if fc.profile == irconfig.ProfileRescue {
		// Rescue stays at least in Strong FEC (6:2), stepping to 5:2 under >22% blackout loss.
		if fc.lossEWMA >= 0.22 {
			fc.dataK, fc.parityM = 5, 2
		} else {
			fc.dataK, fc.parityM = 6, 2
		}
		return
	}

	offThresh := 0.008
	lightOnThresh := 0.010
	strongOnThresh := 0.080
	strongOffThresh := 0.065

	if fc.profile == irconfig.ProfileEco {
		offThresh = 0.015
		lightOnThresh = 0.020
	}

	switch {
	case fc.lossEWMA >= strongOnThresh || (fc.parityM >= 2 && fc.lossEWMA >= strongOffThresh):
		fc.dataK = 6
		fc.parityM = 2
	case fc.lossEWMA >= lightOnThresh || (fc.parityM == 1 && fc.lossEWMA >= offThresh):
		switch {
		case fc.profile == irconfig.ProfileEco:
			fc.dataK = 12
		case fc.lossEWMA < 0.040:
			// Mild loss (1%..4%): ultra-lean 14:1 XOR FEC (~7.1% parity) recovers isolated drops
			// in 0 RTT while preserving maximum wire efficiency on per-flow shaped links.
			fc.dataK = 14
		default:
			fc.dataK = 10
		}
		fc.parityM = 1
	default:
		if fc.profile == irconfig.ProfileGaming {
			fc.dataK = 8
			fc.parityM = 1
		} else {
			fc.dataK = 0
			fc.parityM = 0
		}
	}
}

// fecTXGroup accumulates K data shards on the sender and emits M parity frames.
type fecTXGroup struct {
	nextGroupID uint16
	active      bool
	groupID     uint16
	targetK     int
	targetM     int
	count       int
	maxShardLen int
	shards      [maxFECDataShards][]byte
}

func (g *fecTXGroup) Reset() {
	g.active = false
	g.count = 0
	g.maxShardLen = 0
}

// BeginShard allocates the next FEC tag (groupID, shardIdx, K, M) for an outgoing data packet.
func (g *fecTXGroup) BeginShard(k, m int) (groupID uint16, shardIdx, outK, outM uint8) {
	if !g.active || g.targetK != k || g.targetM != m {
		g.nextGroupID++
		if g.nextGroupID == 0 {
			g.nextGroupID = 1
		}
		g.active = true
		g.groupID = g.nextGroupID
		g.targetK = k
		g.targetM = m
		g.count = 0
		g.maxShardLen = 0
	}
	return g.groupID, uint8(g.count), uint8(g.targetK), uint8(g.targetM)
}

// CommitShard records the sent packet's [pktNum:4][bodyLen:2][body] into the current group.
// When K shards are collected, it computes and returns M parity frames and resets the group.
func (g *fecTXGroup) CommitShard(pktNum uint32, body []byte) []fecParityFrame {
	if !g.active {
		return nil
	}
	idx := g.count
	need := fecShardPrefix + len(body)
	if cap(g.shards[idx]) < need {
		g.shards[idx] = make([]byte, need)
	}
	sh := g.shards[idx][:need]
	binary.BigEndian.PutUint32(sh[0:4], pktNum)
	binary.BigEndian.PutUint16(sh[4:6], uint16(len(body)))
	copy(sh[6:], body)
	g.shards[idx] = sh

	if need > g.maxShardLen {
		g.maxShardLen = need
	}
	g.count++
	if g.count < g.targetK {
		return nil
	}
	return g.emitParity()
}

// FlushPartial immediately emits parity for an incomplete FEC group (e.g. tail FIN burst)
// when at least 2 shards have been accumulated.
func (g *fecTXGroup) FlushPartial() []fecParityFrame {
	if !g.active || g.count < 2 {
		return nil
	}
	return g.emitParity()
}

func (g *fecTXGroup) emitParity() []fecParityFrame {
	k := g.count
	m := g.targetM
	gid := g.groupID
	shardLen := g.maxShardLen
	g.active = false
	g.count = 0
	g.maxShardLen = 0

	if k < 1 || m < 1 || shardLen <= fecShardPrefix {
		return nil
	}

	// Fast path: M == 1 => simple XOR parity (0 RS overhead, ultra-fast).
	if m == 1 {
		parity := make([]byte, shardLen)
		for i := 0; i < k; i++ {
			sh := g.shards[i]
			xorBytes(parity, sh)
		}
		return []fecParityFrame{{
			GroupID:   gid,
			ParityIdx: 0,
			DataK:     uint8(k),
			ParityM:   1,
			Payload:   parity,
		}}
	}

	// Multi-parity path: M >= 2 => Reed-Solomon GF(256) encoding.
	enc, err := getRSEncoder(k, m)
	if err != nil {
		return nil
	}
	matrix := make([][]byte, k+m)
	for i := 0; i < k; i++ {
		buf := make([]byte, shardLen)
		copy(buf, g.shards[i])
		matrix[i] = buf
	}
	for j := 0; j < m; j++ {
		matrix[k+j] = make([]byte, shardLen)
	}
	if err := enc.Encode(matrix); err != nil {
		return nil
	}

	out := make([]fecParityFrame, m)
	for j := 0; j < m; j++ {
		out[j] = fecParityFrame{
			GroupID:   gid,
			ParityIdx: uint8(j),
			DataK:     uint8(k),
			ParityM:   uint8(m),
			Payload:   matrix[k+j],
		}
	}
	return out
}

type recoveredPacket struct {
	PacketNum uint32
	Body      []byte
}

type fecRXGroup struct {
	groupID     uint16
	dataK       int
	parityM     int
	maxShardLen int
	received    int
	dataRecv    int
	completed   bool
	seqOrder    uint64
	shards      [][]byte
}

// fecDecoder tracks bounded active FEC groups on the receiver and reconstructs lost
// data packets in 0 extra RTT as soon as K shards of a group arrive.
type fecDecoder struct {
	groups  map[uint16]*fecRXGroup
	orderNo uint64
}

func newFECDecoder() *fecDecoder {
	return &fecDecoder{
		groups: make(map[uint16]*fecRXGroup, maxActiveFECGroups),
	}
}

func (d *fecDecoder) getOrCreateGroup(groupID uint16, k, m int) *fecRXGroup {
	if k < 1 || k > maxFECDataShards || m < 1 || m > maxFECParityShards {
		return nil
	}
	g, ok := d.groups[groupID]
	if ok {
		if g.dataK != k || g.parityM != m {
			// Reused groupID with new parameters: replace cleanly.
			g = nil
		} else {
			return g
		}
	}

	// Evict oldest group if capacity exceeded.
	if len(d.groups) >= maxActiveFECGroups {
		var oldestID uint16
		var oldestOrder uint64
		first := true
		for id, cg := range d.groups {
			if first || cg.seqOrder < oldestOrder {
				oldestID = id
				oldestOrder = cg.seqOrder
				first = false
			}
		}
		delete(d.groups, oldestID)
	}

	d.orderNo++
	g = &fecRXGroup{
		groupID:  groupID,
		dataK:    k,
		parityM:  m,
		seqOrder: d.orderNo,
		shards:   make([][]byte, k+m),
	}
	d.groups[groupID] = g
	return g
}

// AddDataShard registers an incoming FEC-tagged data packet and attempts 0-RTT recovery
// if parity already arrived and completed the group.
func (d *fecDecoder) AddDataShard(groupID uint16, shardIdx, k, m uint8, pktNum uint32, body []byte) []recoveredPacket {
	if int(shardIdx) >= int(k) {
		return nil
	}
	g := d.getOrCreateGroup(groupID, int(k), int(m))
	if g == nil || g.completed {
		return nil
	}
	if g.shards[shardIdx] != nil {
		return nil // Duplicate shard
	}
	sh := make([]byte, fecShardPrefix+len(body))
	binary.BigEndian.PutUint32(sh[0:4], pktNum)
	binary.BigEndian.PutUint16(sh[4:6], uint16(len(body)))
	copy(sh[6:], body)
	g.shards[shardIdx] = sh
	if len(sh) > g.maxShardLen {
		g.maxShardLen = len(sh)
	}
	g.received++
	g.dataRecv++
	if g.dataRecv == g.dataK {
		g.completed = true
		return nil
	}
	return d.tryReconstruct(g)
}

// AddParityShard registers an incoming FrameFECParity and reconstructs any missing data
// packets immediately once K total shards have arrived.
func (d *fecDecoder) AddParityShard(f fecParityFrame) []recoveredPacket {
	if int(f.ParityIdx) >= int(f.ParityM) || len(f.Payload) <= fecShardPrefix {
		return nil
	}
	g := d.getOrCreateGroup(f.GroupID, int(f.DataK), int(f.ParityM))
	if g == nil || g.completed {
		return nil
	}
	idx := int(f.DataK) + int(f.ParityIdx)
	if g.shards[idx] != nil {
		return nil
	}
	sh := make([]byte, len(f.Payload))
	copy(sh, f.Payload)
	g.shards[idx] = sh
	if len(sh) > g.maxShardLen {
		g.maxShardLen = len(sh)
	}
	g.received++
	return d.tryReconstruct(g)
}

func (d *fecDecoder) tryReconstruct(g *fecRXGroup) []recoveredPacket {
	if g.completed || g.received < g.dataK || g.dataRecv == g.dataK {
		return nil
	}
	shardLen := g.maxShardLen
	if shardLen <= fecShardPrefix {
		return nil
	}

	var recovered []recoveredPacket

	// Fast XOR recovery when M == 1 (exactly 1 missing data shard and parity is present).
	if g.parityM == 1 {
		missingIdx := -1
		for i := 0; i < g.dataK; i++ {
			if g.shards[i] == nil {
				if missingIdx != -1 {
					return nil // >1 missing, unrecoverable with M=1
				}
				missingIdx = i
			}
		}
		if missingIdx < 0 || g.shards[g.dataK] == nil {
			return nil
		}
		rec := make([]byte, shardLen)
		copy(rec, g.shards[g.dataK])
		for i := 0; i < g.dataK; i++ {
			if i != missingIdx {
				xorBytes(rec, g.shards[i])
			}
		}
		g.shards[missingIdx] = rec
		g.dataRecv = g.dataK
		g.completed = true
		if pkt, ok := parseRecoveredShard(rec); ok {
			recovered = append(recovered, pkt)
		}
		return recovered
	}

	// Reed-Solomon recovery for M >= 2.
	enc, err := getRSEncoder(g.dataK, g.parityM)
	if err != nil {
		return nil
	}

	missing := make([]int, 0, g.parityM)
	matrix := make([][]byte, g.dataK+g.parityM)
	for i := 0; i < g.dataK+g.parityM; i++ {
		if g.shards[i] == nil {
			if i < g.dataK {
				missing = append(missing, i)
			}
			matrix[i] = nil
		} else if len(g.shards[i]) == shardLen {
			matrix[i] = g.shards[i]
		} else {
			padded := make([]byte, shardLen)
			copy(padded, g.shards[i])
			matrix[i] = padded
		}
	}
	if len(missing) == 0 {
		g.completed = true
		return nil
	}
	if err := enc.ReconstructData(matrix); err != nil {
		return nil
	}

	g.dataRecv = g.dataK
	g.completed = true
	for _, idx := range missing {
		g.shards[idx] = matrix[idx]
		if pkt, ok := parseRecoveredShard(matrix[idx]); ok {
			recovered = append(recovered, pkt)
		}
	}
	return recovered
}

func parseRecoveredShard(sh []byte) (recoveredPacket, bool) {
	if len(sh) < fecShardPrefix {
		return recoveredPacket{}, false
	}
	pktNum := binary.BigEndian.Uint32(sh[0:4])
	bodyLen := int(binary.BigEndian.Uint16(sh[4:6]))
	if pktNum == 0 || fecShardPrefix+bodyLen > len(sh) {
		return recoveredPacket{}, false
	}
	body := make([]byte, bodyLen)
	copy(body, sh[fecShardPrefix:fecShardPrefix+bodyLen])
	return recoveredPacket{PacketNum: pktNum, Body: body}, true
}

func xorBytes(dst, src []byte) {
	n := len(src)
	if len(dst) < n {
		n = len(dst)
	}
	i := 0
	for i+8 <= n {
		a := binary.LittleEndian.Uint64(dst[i : i+8])
		b := binary.LittleEndian.Uint64(src[i : i+8])
		binary.LittleEndian.PutUint64(dst[i:i+8], a^b)
		i += 8
	}
	for ; i < n; i++ {
		dst[i] ^= src[i]
	}
}
