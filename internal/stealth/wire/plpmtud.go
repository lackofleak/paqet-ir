package wire

import (
	"encoding/binary"
	"sync"
	"time"

	"paqet/internal/irconfig"
	"paqet/internal/stealth/record"
)

const (
	// ProbePayloadLen is the fixed inner payload length for FlagProbe / FlagProbeAck:
	// [probeID: 4B big-endian][targetWireSize: 2B big-endian].
	ProbePayloadLen = 6

	defaultProbeTimeout       = 200 * time.Millisecond
	defaultMaxProbesPerStep   = 3
	defaultBlackholeTimeout   = 600 * time.Millisecond
	defaultBlackholeStallPkts = 4
	defaultValidateInterval   = 10 * time.Second
	defaultBlackholeCooldown  = 30 * time.Second
	defaultMinActivePkts      = 4
)

// PLPMTUDState identifies the RFC 8899 DPLPMTUD state machine phase.
type PLPMTUDState int

const (
	PLPMTUDDisabled PLPMTUDState = iota
	PLPMTUDBase
	PLPMTUDSearching
	PLPMTUDSearchComplete
	PLPMTUDCooldown
)

func (s PLPMTUDState) String() string {
	switch s {
	case PLPMTUDDisabled:
		return "disabled"
	case PLPMTUDBase:
		return "base"
	case PLPMTUDSearching:
		return "searching"
	case PLPMTUDSearchComplete:
		return "search_complete"
	case PLPMTUDCooldown:
		return "cooldown"
	default:
		return "unknown"
	}
}

// PLPMTUDOptions configures blackhole-proof in-band RFC 8899 PLPMTUD.
type PLPMTUDOptions struct {
	Enabled           bool
	Profile           string // Automatically disabled when Profile == "rescue"
	IsIPv6            bool
	BasePayloadMTU    int // Safe base KCP payload MTU (e.g. 1200 IPv6 / 1320 IPv4)
	MaxWireMSS        int // Interface/TCB EffectivePayloadMSS ceiling (e.g. 1428 IPv6 / 1448 IPv4)
	Candidates        []int
	ProbeTimeout      time.Duration
	MaxProbesPerStep  int
	BlackholeTimeout  time.Duration
	ValidateInterval  time.Duration
	CooldownDuration  time.Duration
	MinActivePkts     int
	Now               func() time.Time
	OnMTUChange       func(newPayloadMTU int)
}

// ProbeRequest describes a single in-band encrypted probe to send on the wire.
type ProbeRequest struct {
	ProbeID        uint32
	TargetWireSize int
	Payload        [ProbePayloadLen]byte
}

// PLPMTUD implements RFC 8899 Packetization Layer Path MTU Discovery using
// encrypted in-band FlagProbe / FlagProbeAck records (never relying on ICMP PTB).
// Zero background goroutines or idle timers: all probing and blackhole checks are
// driven strictly by active traffic (respecting Zero-Idle-Chatter).
type PLPMTUD struct {
	enabled          bool
	basePayloadMTU   int
	baseWireSize     int
	maxWireMSS       int
	candidates       []int // Candidate TLS record wire sizes strictly > baseWireSize and <= maxWireMSS
	probeTimeout     time.Duration
	maxProbesPerStep int
	blackholeTimeout time.Duration
	validateInterval time.Duration
	cooldownDuration time.Duration
	minActivePkts    int
	nowFn            func() time.Time
	onMTUChange      func(newPayloadMTU int)

	mu sync.Mutex

	state             PLPMTUDState
	currentPayloadMTU int
	currentWireSize   int

	activeTxPkts uint64
	nextProbeID  uint32
	candIdx      int

	// Active in-flight probe (search or blackhole validation).
	probeInFlight    bool
	probeIsValidate  bool
	probeID          uint32
	probeTargetWire  int
	probeSentAt      time.Time
	probeAttempts    int

	// Blackhole tracking when currentWireSize > baseWireSize.
	lastConfirmAt        time.Time
	lastPeerProgressAt   time.Time
	firstLargeNoRxAt     time.Time
	largeSentSinceLastRx int
	largeWindowSent      int
	largeWindowLoss      int
	smallWindowSent      int
	smallWindowLoss      int

	cooldownUntil time.Time
	snapBacks     uint64
}

// DefaultPLPMTUDCandidates returns the default candidate TLS record wire sizes
// for IPv6 (1280 -> 1360 -> 1420) or IPv4 (1380 -> 1420).
func DefaultPLPMTUDCandidates(isIPv6 bool) []int {
	if isIPv6 {
		return []int{1280, 1360, 1420}
	}
	return []int{1380, 1420}
}

// EncodeProbePayload encodes (probeID, targetWireSize) into the 6-byte probe payload.
func EncodeProbePayload(probeID uint32, targetWireSize int) [ProbePayloadLen]byte {
	var b [ProbePayloadLen]byte
	binary.BigEndian.PutUint32(b[0:4], probeID)
	binary.BigEndian.PutUint16(b[4:6], uint16(targetWireSize))
	return b
}

// DecodeProbePayload decodes a 6-byte FlagProbe / FlagProbeAck payload.
func DecodeProbePayload(p []byte) (probeID uint32, targetWireSize int, ok bool) {
	if len(p) != ProbePayloadLen {
		return 0, 0, false
	}
	probeID = binary.BigEndian.Uint32(p[0:4])
	targetWireSize = int(binary.BigEndian.Uint16(p[4:6]))
	if probeID == 0 || targetWireSize <= record.TotalOverhead || targetWireSize > record.MaxRecordWireLen {
		return 0, 0, false
	}
	return probeID, targetWireSize, true
}

// NewPLPMTUD constructs a zero-idle-chatter in-band PLPMTUD controller.
func NewPLPMTUD(opts PLPMTUDOptions) *PLPMTUD {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	maxWireMSS := opts.MaxWireMSS
	if maxWireMSS <= record.TotalOverhead {
		if opts.IsIPv6 {
			maxWireMSS = 1428
		} else {
			maxWireMSS = 1448
		}
	}

	basePayload := opts.BasePayloadMTU
	if basePayload <= 0 {
		if opts.IsIPv6 {
			basePayload = irconfig.DefaultMTUIPv6
		} else {
			basePayload = irconfig.DefaultMTUIPv4
		}
	}
	if basePayload+record.TotalOverhead > maxWireMSS {
		basePayload = maxWireMSS - record.TotalOverhead
	}
	baseWire := basePayload + record.TotalOverhead

	// Emergency Rule: always disable MTU step-up in rescue profile.
	enabled := opts.Enabled && opts.Profile != irconfig.ProfileRescue

	rawCands := opts.Candidates
	if len(rawCands) == 0 {
		rawCands = DefaultPLPMTUDCandidates(opts.IsIPv6)
	}
	var cands []int
	for _, c := range rawCands {
		if c > baseWire && c <= maxWireMSS {
			cands = append(cands, c)
		}
	}
	if len(cands) == 0 {
		enabled = false
	}

	probeTO := opts.ProbeTimeout
	if probeTO <= 0 {
		probeTO = defaultProbeTimeout
	}
	maxProbes := opts.MaxProbesPerStep
	if maxProbes <= 0 {
		maxProbes = defaultMaxProbesPerStep
	}
	bhTO := opts.BlackholeTimeout
	if bhTO <= 0 {
		bhTO = defaultBlackholeTimeout
	}
	valInt := opts.ValidateInterval
	if valInt <= 0 {
		valInt = defaultValidateInterval
	}
	cd := opts.CooldownDuration
	if cd <= 0 {
		cd = defaultBlackholeCooldown
	}
	minActive := opts.MinActivePkts
	if minActive <= 0 {
		minActive = defaultMinActivePkts
	}

	state := PLPMTUDBase
	if !enabled {
		state = PLPMTUDDisabled
	}

	return &PLPMTUD{
		enabled:           enabled,
		basePayloadMTU:    basePayload,
		baseWireSize:      baseWire,
		maxWireMSS:        maxWireMSS,
		candidates:        cands,
		probeTimeout:      probeTO,
		maxProbesPerStep:  maxProbes,
		blackholeTimeout:  bhTO,
		validateInterval:  valInt,
		cooldownDuration:  cd,
		minActivePkts:     minActive,
		nowFn:             nowFn,
		onMTUChange:       opts.OnMTUChange,
		state:             state,
		currentPayloadMTU: basePayload,
		currentWireSize:   baseWire,
	}
}

// Enabled reports whether PLPMTUD probing is enabled for this flow.
func (p *PLPMTUD) Enabled() bool {
	return p != nil && p.enabled
}

// CurrentPayloadMTU returns the currently confirmed safe KCP/datagram payload MTU.
func (p *PLPMTUD) CurrentPayloadMTU() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.currentPayloadMTU
}

// CurrentWireSize returns the currently confirmed safe TLS record wire length.
func (p *PLPMTUD) CurrentWireSize() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.currentWireSize
}

// State returns the current RFC 8899 state.
func (p *PLPMTUD) State() PLPMTUDState {
	if p == nil {
		return PLPMTUDDisabled
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

// SnapBacks returns the number of emergency blackhole snap-backs executed.
func (p *PLPMTUD) SnapBacks() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snapBacks
}

// OnPacketSent records an active outgoing data packet and returns an optional
// encrypted in-band probe to transmit immediately (never called when idle).
func (p *PLPMTUD) OnPacketSent(wireLen int, isRetrans bool) (ProbeRequest, bool) {
	if p == nil || !p.enabled {
		return ProbeRequest{}, false
	}

	now := p.nowFn()
	var notifyMTU int
	var shouldNotify bool

	p.mu.Lock()
	p.activeTxPkts++

	// Track large vs small packet delivery / loss asymmetry when above base MTU.
	if p.currentWireSize > p.baseWireSize {
		if wireLen > p.baseWireSize {
			p.largeSentSinceLastRx++
			p.largeWindowSent++
			if isRetrans {
				p.largeWindowLoss++
			}
			if p.firstLargeNoRxAt.IsZero() {
				p.firstLargeNoRxAt = now
			}
		} else {
			p.smallWindowSent++
			if isRetrans {
				p.smallWindowLoss++
			}
		}

		// Check immediate anomalous loss on large packets vs small packets.
		if p.detectAnomalousLargeLossLocked(now) {
			notifyMTU = p.snapBackLocked(now)
			shouldNotify = true
		}
	}

	var req ProbeRequest
	var sendProbe bool
	if !shouldNotify {
		req, sendProbe, notifyMTU, shouldNotify = p.stepStateLocked(now)
	}
	cb := p.onMTUChange
	p.mu.Unlock()

	if shouldNotify && cb != nil {
		cb(notifyMTU)
	}
	return req, sendProbe
}

// OnPeerProgress records that an authenticated packet/ACK arrived from the peer,
// resetting large-packet stall tracking.
func (p *PLPMTUD) OnPeerProgress() {
	if p == nil || !p.enabled {
		return
	}
	now := p.nowFn()
	p.mu.Lock()
	p.lastPeerProgressAt = now
	p.largeSentSinceLastRx = 0
	p.firstLargeNoRxAt = time.Time{}
	p.mu.Unlock()
}

// OnProbeAck handles an authenticated encrypted FlagProbeAck from the peer.
// Only upon explicit matching FlagProbeAck does PLPMTUD raise CurrentPayloadMTU.
func (p *PLPMTUD) OnProbeAck(probeID uint32, targetWireSize int) (raised bool, newPayloadMTU int) {
	if p == nil || !p.enabled {
		return false, 0
	}

	now := p.nowFn()
	var cb func(int)

	p.mu.Lock()
	p.lastPeerProgressAt = now
	p.largeSentSinceLastRx = 0
	p.firstLargeNoRxAt = time.Time{}

	if !p.probeInFlight || p.probeID != probeID || p.probeTargetWire != targetWireSize {
		p.mu.Unlock()
		return false, p.currentPayloadMTU
	}

	p.probeInFlight = false
	p.probeAttempts = 0
	p.lastConfirmAt = now

	if p.probeIsValidate {
		p.probeIsValidate = false
		p.resetLossWindowsLocked()
		mtu := p.currentPayloadMTU
		p.mu.Unlock()
		return false, mtu
	}

	// Search probe succeeded! Raise MTU to confirmed wire size.
	confirmedPayload := targetWireSize - record.TotalOverhead
	if confirmedPayload > p.currentPayloadMTU && targetWireSize <= p.maxWireMSS {
		p.currentWireSize = targetWireSize
		p.currentPayloadMTU = confirmedPayload
		raised = true
		newPayloadMTU = confirmedPayload
		cb = p.onMTUChange
	} else {
		newPayloadMTU = p.currentPayloadMTU
	}

	p.candIdx++
	if p.candIdx >= len(p.candidates) {
		p.state = PLPMTUDSearchComplete
	}
	p.resetLossWindowsLocked()
	p.mu.Unlock()

	if raised && cb != nil {
		cb(newPayloadMTU)
	}
	return raised, newPayloadMTU
}

// CheckTimeout evaluates in-flight probe or blackhole timeouts (also called during active traffic).
func (p *PLPMTUD) CheckTimeout() (ProbeRequest, bool) {
	if p == nil || !p.enabled {
		return ProbeRequest{}, false
	}
	now := p.nowFn()

	p.mu.Lock()
	req, sendProbe, notifyMTU, shouldNotify := p.stepStateLocked(now)
	cb := p.onMTUChange
	p.mu.Unlock()

	if shouldNotify && cb != nil {
		cb(notifyMTU)
	}
	return req, sendProbe
}

func (p *PLPMTUD) detectAnomalousLargeLossLocked(now time.Time) bool {
	// Case 1: Large packets are stalling completely with zero peer RX progress past blackholeTimeout.
	if p.largeSentSinceLastRx >= defaultBlackholeStallPkts &&
		!p.firstLargeNoRxAt.IsZero() &&
		now.Sub(p.firstLargeNoRxAt) >= p.blackholeTimeout {
		return true
	}

	// Case 2: Large packets suffer overwhelming retransmissions while small packets do not
	// (threshold 75% avoids false blackhole snap-backs on normal 3-10% random WAN loss).
	if p.largeWindowSent >= 8 && p.largeWindowLoss >= 6 {
		largeLossRate := float64(p.largeWindowLoss) / float64(p.largeWindowSent)
		smallLossRate := 0.0
		if p.smallWindowSent >= 4 {
			smallLossRate = float64(p.smallWindowLoss) / float64(p.smallWindowSent)
		}
		if largeLossRate >= 0.75 && largeLossRate >= smallLossRate+0.35 {
			return true
		}
	}

	// Decay stale windows smoothly so brief normal bursts don't accumulate forever.
	if p.largeWindowSent+p.smallWindowSent >= 64 {
		p.largeWindowSent /= 2
		p.largeWindowLoss /= 2
		p.smallWindowSent /= 2
		p.smallWindowLoss /= 2
	}
	return false
}

func (p *PLPMTUD) stepStateLocked(now time.Time) (req ProbeRequest, sendProbe bool, notifyMTU int, shouldNotify bool) {
	switch p.state {
	case PLPMTUDDisabled:
		return ProbeRequest{}, false, 0, false

	case PLPMTUDCooldown:
		if now.Before(p.cooldownUntil) {
			return ProbeRequest{}, false, 0, false
		}
		p.state = PLPMTUDBase
		p.candIdx = 0
		fallthrough

	case PLPMTUDBase:
		if p.activeTxPkts < uint64(p.minActivePkts) || p.candIdx >= len(p.candidates) {
			return ProbeRequest{}, false, 0, false
		}
		p.state = PLPMTUDSearching
		return p.issueProbeLocked(now, p.candidates[p.candIdx], false), true, 0, false

	case PLPMTUDSearching:
		if !p.probeInFlight {
			if p.candIdx >= len(p.candidates) {
				p.state = PLPMTUDSearchComplete
				return ProbeRequest{}, false, 0, false
			}
			return p.issueProbeLocked(now, p.candidates[p.candIdx], false), true, 0, false
		}
		if now.Sub(p.probeSentAt) < p.probeTimeout {
			return ProbeRequest{}, false, 0, false
		}
		if p.probeAttempts < p.maxProbesPerStep {
			return p.issueProbeLocked(now, p.probeTargetWire, p.probeIsValidate), true, 0, false
		}
		// Probe exhausted without ACK.
		p.probeInFlight = false
		p.probeAttempts = 0
		if p.probeIsValidate {
			p.probeIsValidate = false
			mtu := p.snapBackLocked(now)
			return ProbeRequest{}, false, mtu, true
		}
		// Candidate step failed: stay at last confirmed MTU and stop searching.
		p.state = PLPMTUDSearchComplete
		p.lastConfirmAt = now
		return ProbeRequest{}, false, 0, false

	case PLPMTUDSearchComplete:
		if p.currentWireSize <= p.baseWireSize {
			return ProbeRequest{}, false, 0, false
		}
		if p.probeInFlight {
			if now.Sub(p.probeSentAt) < p.probeTimeout {
				return ProbeRequest{}, false, 0, false
			}
			if p.probeAttempts < p.maxProbesPerStep {
				return p.issueProbeLocked(now, p.currentWireSize, true), true, 0, false
			}
			// Validation probe failed -> blackhole detected! Immediate snap-back.
			p.probeInFlight = false
			p.probeIsValidate = false
			p.probeAttempts = 0
			mtu := p.snapBackLocked(now)
			return ProbeRequest{}, false, mtu, true
		}

		// Trigger validation probe on early stall suspicion, repeated large-packet loss,
		// or periodic validate interval (zero probes when idle).
		earlyStall := p.largeSentSinceLastRx >= defaultBlackholeStallPkts &&
			!p.firstLargeNoRxAt.IsZero() &&
			now.Sub(p.firstLargeNoRxAt) >= p.probeTimeout
		lossSuspicion := p.largeWindowSent >= 12 && p.largeWindowLoss*10 >= p.largeWindowSent*3
		periodicDue := !p.lastConfirmAt.IsZero() && now.Sub(p.lastConfirmAt) >= p.validateInterval
		if earlyStall || lossSuspicion || periodicDue {
			return p.issueProbeLocked(now, p.currentWireSize, true), true, 0, false
		}
		return ProbeRequest{}, false, 0, false
	}

	return ProbeRequest{}, false, 0, false
}

func (p *PLPMTUD) issueProbeLocked(now time.Time, targetWire int, isValidate bool) ProbeRequest {
	p.nextProbeID++
	if p.nextProbeID == 0 {
		p.nextProbeID = 1
	}
	p.probeInFlight = true
	p.probeIsValidate = isValidate
	p.probeID = p.nextProbeID
	p.probeTargetWire = targetWire
	p.probeSentAt = now
	p.probeAttempts++

	return ProbeRequest{
		ProbeID:        p.probeID,
		TargetWireSize: targetWire,
		Payload:        EncodeProbePayload(p.probeID, targetWire),
	}
}

func (p *PLPMTUD) snapBackLocked(now time.Time) int {
	p.currentWireSize = p.baseWireSize
	p.currentPayloadMTU = p.basePayloadMTU
	p.state = PLPMTUDCooldown
	p.cooldownUntil = now.Add(p.cooldownDuration)
	p.probeInFlight = false
	p.probeIsValidate = false
	p.probeAttempts = 0
	p.candIdx = 0
	p.largeSentSinceLastRx = 0
	p.firstLargeNoRxAt = time.Time{}
	p.resetLossWindowsLocked()
	p.snapBacks++
	return p.basePayloadMTU
}

func (p *PLPMTUD) resetLossWindowsLocked() {
	p.largeWindowSent = 0
	p.largeWindowLoss = 0
	p.smallWindowSent = 0
	p.smallWindowLoss = 0
}
