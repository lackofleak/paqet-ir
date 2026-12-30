package wire

import (
	"context"
	"encoding/binary"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/irconfig"
)

const (
	defaultPacerMSS            = 1400
	defaultPacerBurstMSS       = 6 // Bounded burst in [4, 8] MSS
	minPacerBurstMSS           = 4
	maxPacerBurstMSS           = 8
	defaultPacerMaxRateMbps    = 1000.0
	defaultPacerInitRateMbps   = 55.0
	defaultMinSurvivalMbps     = 2.0
	defaultRescueSurvivalMbps  = 5.0
	defaultPacerMinWindow      = 200 * time.Millisecond
	defaultPacerMaxWindow      = 500 * time.Millisecond
	minTimerSleep              = 1 * time.Millisecond // Avoid Linux sub-ms hrtimer slack overhead while staying inside bounded burst
	maxSinglePaceWait          = 100 * time.Millisecond
	highLossStatelessThreshold = 0.10
	btlBwWindowCount           = 8

	// kcp-go segment command constants (for lightweight zero-alloc TX/RX loss/delivery observation).
	kcpHeaderLen = 24
	kcpCmdPush   = 81
	kcpCmdAck    = 82
)

// PacerOptions configures the adaptive token-bucket TX packet pacer.
type PacerOptions struct {
	Enabled         bool
	Profile         string  // "eco", "balanced", "gaming", "throughput", "rescue", "custom"
	StealthMode     string  // "tls13_real", "stateless_psk", "auto"
	MaxRateMbps     float64 // 0 => default ceiling (1000 Mbps)
	MinSurvivalMbps float64 // 0 => profile default (2 Mbps normal, 5 Mbps rescue)
	InitialRateMbps float64 // 0 => profile default
	BurstMSS        int     // Bounded burst in MSS units (clamped to [4, 8], default 6)
	MSS             int     // Packet size reference in bytes (default 1400)
	FECEnabled      bool    // True when KCP Reed-Solomon FEC wraps outer KCP headers
	Now             func() time.Time
}

// PacerStats is a point-in-time snapshot of Pacer state.
type PacerStats struct {
	Enabled         bool
	PacedPackets    uint64
	CurrentRateMbps float64
	LossRatio       float64
	MinRTT          time.Duration
	SRTT            time.Duration
	FloorActive     bool
}

// Pacer implements a smooth, delivery-rate- and RTT-aware token-bucket packet pacer
// with bounded burst size (4–8 MSS) and zero background goroutines or idle timers
// (strictly preserving Zero-Idle-Chatter silence when idle).
type Pacer struct {
	enabled    bool
	profile    string
	isRescue   bool
	isStateless bool
	fecEnabled bool
	nowFn      func() time.Time

	minRateBps       float64
	maxRateBps       float64
	survivalFloorBps float64
	burstBytes       float64

	pacedPackets atomic.Uint64

	mu           sync.Mutex
	rateBps      float64
	tokens       float64
	lastRefillNs int64
	floorActive  bool

	// Input-side smooth feeder bucket (keeps kcp-go flush batches small so kcp.mutex
	// is never held for >5ms and segment.resendts stays accurate to true wire TX time).
	inMu           sync.Mutex
	inTokens       float64
	inLastRefillNs int64

	minRTT time.Duration
	srtt   time.Duration

	// Sliding measurement window (updated strictly on active TX/RX calls).
	winStartNs        int64
	winTxBytes        uint64
	winDeliveredBytes uint64
	winSentPkts       uint64
	winRetransPkts    uint64
	lastLossRatio     float64
	hasLossSample     bool
	bwSamples         [btlBwWindowCount]float64
	bwSampleIdx       int

	// Lightweight KCP SN watermark for non-FEC retransmit detection.
	hasMaxSN  bool
	maxSentSN uint32
	hasMaxAck bool
	maxAckUna uint32
}

// NewPacer constructs an adaptive TX packet pacer with zero background goroutines.
func NewPacer(opts PacerOptions) *Pacer {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	mss := opts.MSS
	if mss <= 0 {
		mss = defaultPacerMSS
	}
	burstMSS := opts.BurstMSS
	if burstMSS <= 0 {
		burstMSS = defaultPacerBurstMSS
	}
	if burstMSS < minPacerBurstMSS {
		burstMSS = minPacerBurstMSS
	}
	if burstMSS > maxPacerBurstMSS {
		burstMSS = maxPacerBurstMSS
	}

	isRescue := opts.Profile == irconfig.ProfileRescue
	isStateless := opts.StealthMode == irconfig.StealthModeStatelessPSK

	maxMbps := opts.MaxRateMbps
	if maxMbps <= 0 {
		maxMbps = defaultPacerMaxRateMbps
	}

	survivalMbps := opts.MinSurvivalMbps
	if survivalMbps <= 0 {
		if isRescue {
			survivalMbps = defaultRescueSurvivalMbps
		} else {
			survivalMbps = defaultMinSurvivalMbps
		}
	}
	if survivalMbps > maxMbps {
		survivalMbps = maxMbps
	}

	minMbps := survivalMbps
	if minMbps > maxMbps {
		minMbps = maxMbps
	}

	initMbps := opts.InitialRateMbps
	if initMbps <= 0 {
		switch opts.Profile {
		case irconfig.ProfileEco:
			initMbps = 25.0
		case irconfig.ProfileThroughput:
			initMbps = 80.0
		case irconfig.ProfileRescue:
			initMbps = 20.0
		default:
			initMbps = defaultPacerInitRateMbps
		}
	}
	if initMbps > maxMbps {
		initMbps = maxMbps
	}
	if initMbps < minMbps {
		initMbps = minMbps
	}

	burstBytes := float64(burstMSS * mss)
	nowNs := nowFn().UnixNano()

	return &Pacer{
		enabled:          opts.Enabled,
		profile:          opts.Profile,
		isRescue:         isRescue,
		isStateless:      isStateless,
		fecEnabled:       opts.FECEnabled,
		nowFn:            nowFn,
		minRateBps:       mbpsToBps(minMbps),
		maxRateBps:       mbpsToBps(maxMbps),
		survivalFloorBps: mbpsToBps(survivalMbps),
		burstBytes:       burstBytes,
		rateBps:          mbpsToBps(initMbps),
		tokens:           burstBytes,
		lastRefillNs:     nowNs,
		inTokens:         burstBytes,
		inLastRefillNs:   nowNs,
		winStartNs:       nowNs,
		floorActive:      isRescue,
	}
}

// Enabled reports whether pacing is active.
func (p *Pacer) Enabled() bool {
	return p != nil && p.enabled
}

// Pace smooths packet transmission for a wire packet of size wireBytes.
// It reserves tokens under a short critical section and sleeps outside the lock
// if needed, respecting ctx cancellation and zero-idle-chatter guarantees.
func (p *Pacer) Pace(ctx context.Context, wireBytes int) error {
	if p == nil || !p.enabled || wireBytes <= 0 {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	p.pacedPackets.Add(1)

	now := p.nowFn()
	nowNs := now.UnixNano()

	p.mu.Lock()
	p.refillLocked(nowNs)
	p.winTxBytes += uint64(wireBytes)
	p.maybeAdaptLocked(nowNs)

	need := float64(wireBytes)
	var wait time.Duration
	if p.tokens >= need {
		p.tokens -= need
	} else {
		deficit := need - p.tokens
		p.tokens -= need
		if p.rateBps > 0 {
			waitSec := deficit / p.rateBps
			wait = time.Duration(waitSec * float64(time.Second))
			if wait < minTimerSleep && -p.tokens <= p.burstBytes/2 {
				// Coalesce tiny sub-millisecond timer sleeps within half a burst budget
				// to avoid Linux hrtimer slack throttling high-speed links while keeping
				// wire bursts strictly bounded within [4, 8] MSS.
				wait = 0
			} else if wait > maxSinglePaceWait {
				// Clamp backlog debt so a paused sender or sudden rate drop never stalls forever.
				p.tokens = -p.rateBps * maxSinglePaceWait.Seconds()
				wait = maxSinglePaceWait
			}
		}
	}
	p.mu.Unlock()

	if wait <= 0 {
		return nil
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	if ctx == nil {
		<-timer.C
		return nil
	}
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// refillLocked tops up the token bucket bounded by burstBytes (4–8 MSS).
func (p *Pacer) refillLocked(nowNs int64) {
	if p.lastRefillNs == 0 {
		p.lastRefillNs = nowNs
		p.tokens = p.burstBytes
		return
	}
	elapsedNs := nowNs - p.lastRefillNs
	if elapsedNs <= 0 {
		return
	}
	p.lastRefillNs = nowNs
	added := (float64(elapsedNs) / 1e9) * p.rateBps
	p.tokens += added
	if p.tokens > p.burstBytes {
		p.tokens = p.burstBytes
	}
}

// ObserveRTT records a live RTT sample (e.g. from Shadow TCP TSecr or KCP ACK).
func (p *Pacer) ObserveRTT(rtt time.Duration) {
	if p == nil || rtt <= 0 || rtt > 30*time.Second {
		return
	}
	nowNs := p.nowFn().UnixNano()
	p.mu.Lock()
	if p.minRTT == 0 || rtt < p.minRTT {
		p.minRTT = rtt
	}
	if p.srtt == 0 {
		p.srtt = rtt
	} else {
		// EWMA: 7/8 old + 1/8 sample.
		p.srtt = (p.srtt*7 + rtt) / 8
	}
	p.maybeAdaptLocked(nowNs)
	p.mu.Unlock()
}

// ObserveDelivery records confirmed peer delivery bytes (e.g. from KCP ACKs or Shadow TCP ACK advance).
func (p *Pacer) ObserveDelivery(deliveredBytes uint64) {
	if p == nil || deliveredBytes == 0 {
		return
	}
	nowNs := p.nowFn().UnixNano()
	p.mu.Lock()
	p.winDeliveredBytes += deliveredBytes
	p.maybeAdaptLocked(nowNs)
	p.mu.Unlock()
}

// ObserveLoss records explicit packet loss / retransmission counts for adaptive pacing control.
func (p *Pacer) ObserveLoss(lostPkts, totalPkts uint64) {
	if p == nil || totalPkts == 0 {
		return
	}
	nowNs := p.nowFn().UnixNano()
	p.mu.Lock()
	p.winRetransPkts += lostPkts
	p.winSentPkts += totalPkts
	p.maybeAdaptLocked(nowNs)
	p.mu.Unlock()
}

// ObserveKCPTx inspects an outgoing KCP payload (when FEC is disabled) to classify
// whether it is a pure ACK (bypass pacing) and whether it contains retransmitted PUSH segments.
func (p *Pacer) ObserveKCPTx(kcpPayload []byte) (isPureAck bool, isRetrans bool) {
	if len(kcpPayload) < kcpHeaderLen {
		return false, false
	}
	if p != nil && p.fecEnabled {
		// With FEC enabled, the outer 8 bytes are FEC header; small frames are still control/ACKs.
		return len(kcpPayload) <= 48, false
	}

	var pushCount, retransCount uint64
	hasNonAck := false
	off := 0
	for off+kcpHeaderLen <= len(kcpPayload) {
		cmd := kcpPayload[off+4]
		dataLen := int(binary.LittleEndian.Uint32(kcpPayload[off+20 : off+24]))
		if off+kcpHeaderLen+dataLen > len(kcpPayload) {
			break
		}
		if cmd == kcpCmdPush {
			hasNonAck = true
			sn := binary.LittleEndian.Uint32(kcpPayload[off+12 : off+16])
			pushCount++
			if p != nil {
				p.mu.Lock()
				if p.hasMaxSN && int32(sn-p.maxSentSN) <= 0 {
					retransCount++
					isRetrans = true
				} else {
					p.maxSentSN = sn
					p.hasMaxSN = true
				}
				p.mu.Unlock()
			}
		} else if cmd != kcpCmdAck {
			hasNonAck = true
		}
		off += kcpHeaderLen + dataLen
	}

	if off > 0 && !hasNonAck {
		return true, false
	}
	if p != nil && pushCount > 0 {
		nowNs := p.nowFn().UnixNano()
		p.mu.Lock()
		p.winSentPkts += pushCount
		p.winRetransPkts += retransCount
		p.maybeAdaptLocked(nowNs)
		p.mu.Unlock()
	}
	return false, isRetrans
}

// ObserveKCPRx inspects an incoming KCP payload (when FEC is disabled) to measure
// confirmed delivery progress from peer KCP cumulative UNA advances.
func (p *Pacer) ObserveKCPRx(kcpPayload []byte, approxSegBytes int) {
	if p == nil || p.fecEnabled || len(kcpPayload) < kcpHeaderLen {
		return
	}
	if approxSegBytes <= 0 {
		approxSegBytes = defaultPacerMSS
	}
	var maxUna uint32
	hasUna := false
	off := 0
	for off+kcpHeaderLen <= len(kcpPayload) {
		dataLen := int(binary.LittleEndian.Uint32(kcpPayload[off+20 : off+24]))
		if off+kcpHeaderLen+dataLen > len(kcpPayload) {
			break
		}
		una := binary.LittleEndian.Uint32(kcpPayload[off+16 : off+20])
		if !hasUna || int32(una-maxUna) > 0 {
			maxUna = una
			hasUna = true
		}
		off += kcpHeaderLen + dataLen
	}
	if !hasUna {
		return
	}
	var newlyAcked uint64
	p.mu.Lock()
	if !p.hasMaxAck {
		p.maxAckUna = maxUna
		p.hasMaxAck = true
	} else if diff := int32(maxUna - p.maxAckUna); diff > 0 && diff < 65536 {
		p.maxAckUna = maxUna
		newlyAcked = uint64(diff)
	}
	p.mu.Unlock()
	if newlyAcked > 0 {
		p.ObserveDelivery(newlyAcked * uint64(approxSegBytes))
	}
}

// maybeAdaptLocked adjusts rateBps once per measurement window using RTT inflation,
// delivery rate, and packet loss feedback, while enforcing the emergency survival floor.
func (p *Pacer) maybeAdaptLocked(nowNs int64) {
	if !p.enabled {
		return
	}
	if p.winStartNs == 0 {
		p.winStartNs = nowNs
		return
	}

	window := defaultPacerMinWindow
	if p.minRTT > 0 {
		rttWin := (p.minRTT * 3) / 2
		if rttWin > window {
			window = rttWin
		}
		if window > defaultPacerMaxWindow {
			window = defaultPacerMaxWindow
		}
	}

	elapsedNs := nowNs - p.winStartNs
	if elapsedNs < window.Nanoseconds() {
		return
	}

	dtSec := float64(elapsedNs) / 1e9
	txRate := float64(p.winTxBytes) / dtSec
	deliveredRate := float64(p.winDeliveredBytes) / dtSec

	lossRatio := p.lastLossRatio
	if p.winSentPkts >= 24 {
		sampleLoss := float64(p.winRetransPkts) / float64(p.winSentPkts)
		if sampleLoss > 1.0 {
			sampleLoss = 1.0
		}
		if !p.hasLossSample {
			lossRatio = sampleLoss
			p.hasLossSample = true
		} else {
			lossRatio = 0.70*p.lastLossRatio + 0.30*sampleLoss
		}
		p.lastLossRatio = lossRatio
	}

	// Reset window counters immediately.
	p.winStartNs = nowNs
	p.winTxBytes = 0
	p.winDeliveredBytes = 0
	p.winSentPkts = 0
	p.winRetransPkts = 0

	// Record windowed max delivery rate (BBR-style bottleneck bandwidth estimate).
	if deliveredRate > 0 {
		p.bwSamples[p.bwSampleIdx%btlBwWindowCount] = deliveredRate
		p.bwSampleIdx++
	}
	btlBw := 0.0
	for _, s := range p.bwSamples {
		if s > btlBw {
			btlBw = s
		}
	}

	// Determine active minimum floor (Emergency Brutal Minimum Survival Floor).
	effectiveFloor := p.minRateBps
	floorActive := false
	if p.isRescue || (p.isStateless && lossRatio >= highLossStatelessThreshold) {
		if p.survivalFloorBps > effectiveFloor {
			effectiveFloor = p.survivalFloorBps
		}
		floorActive = true
	}
	p.floorActive = floorActive

	// Skip rate adaptation if the link was mostly idle during this window.
	if txRate < p.rateBps*0.15 && deliveredRate == 0 {
		if p.rateBps < effectiveFloor {
			p.rateBps = effectiveFloor
		}
		return
	}

	// Tolerate normal 3-5% Iran WAN random loss and 25-40ms KCP/TCP delayed-ACK batching;
	// back off ONLY on genuine queue buildup (RTT inflation > 50% + 35ms) or severe
	// congestion loss (>18%). Never collapse rate by more than 15% in a single window
	// (preventing startup partial-window btlBw readings from triggering an RTO death spiral).
	queueInflated := p.minRTT > 0 && p.srtt > time.Duration(float64(p.minRTT)*1.50+float64(35*time.Millisecond))
	highLoss := lossRatio > 0.18

	nextRate := p.rateBps
	switch {
	case queueInflated || highLoss:
		// Smooth multiplicative decrease bounded to at most -15% per window.
		target := p.rateBps * 0.85
		if btlBw > 0 && btlBw*0.95 > target {
			target = btlBw * 0.95
		}
		if target > p.rateBps*0.92 {
			target = p.rateBps * 0.92
		}
		nextRate = target
	case txRate >= p.rateBps*0.45 && lossRatio <= 0.14:
		// Link is healthy (no queue buildup) and sender is utilizing current pacing rate:
		// probe upward smoothly.
		probe := p.rateBps * 1.20
		if btlBw > 0 && btlBw*1.15 > probe {
			probe = btlBw * 1.15
		}
		nextRate = probe
	}

	if nextRate < effectiveFloor {
		nextRate = effectiveFloor
	}
	if nextRate > p.maxRateBps {
		nextRate = p.maxRateBps
	}
	if !math.IsNaN(nextRate) && !math.IsInf(nextRate, 0) && nextRate > 0 {
		p.rateBps = nextRate
	}
}

// PaceInput smoothly paces application/smux payload writes BEFORE they enter kcp-go's
// send queue, keeping per-flush bursts small (~4-8 MSS) so kcp-go's internal segment
// timestamps and RTOs reflect true wire transmission time without spurious RTO storms.
// headroomFactor (e.g. 0.90) leaves wire pacing headroom for KCP headers and retransmits.
func (p *Pacer) PaceInput(ctx context.Context, payloadBytes int, headroomFactor float64) error {
	if p == nil || !p.enabled || payloadBytes <= 0 {
		return nil
	}
	if headroomFactor <= 0 || headroomFactor > 1.0 {
		headroomFactor = 0.90
	}

	p.mu.Lock()
	rate := p.rateBps * headroomFactor
	burst := p.burstBytes
	p.mu.Unlock()
	if rate <= 0 {
		return nil
	}

	nowNs := p.nowFn().UnixNano()
	p.inMu.Lock()
	if p.inLastRefillNs == 0 {
		p.inLastRefillNs = nowNs
		p.inTokens = burst
	} else if elapsedNs := nowNs - p.inLastRefillNs; elapsedNs > 0 {
		p.inLastRefillNs = nowNs
		p.inTokens += (float64(elapsedNs) / 1e9) * rate
		if p.inTokens > burst {
			p.inTokens = burst
		}
	}

	need := float64(payloadBytes)
	var wait time.Duration
	if p.inTokens >= need {
		p.inTokens -= need
	} else {
		deficit := need - p.inTokens
		p.inTokens -= need
		wait = time.Duration((deficit / rate) * float64(time.Second))
		if wait < minTimerSleep && -p.inTokens <= burst/2 {
			wait = 0
		} else if wait > maxSinglePaceWait {
			p.inTokens = -rate * maxSinglePaceWait.Seconds()
			wait = maxSinglePaceWait
		}
	}
	p.inMu.Unlock()

	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	if ctx == nil {
		<-timer.C
		return nil
	}
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// CurrentRateMbps returns the pacer's live pacing rate in megabits per second.
func (p *Pacer) CurrentRateMbps() float64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return bpsToMbps(p.rateBps)
}

// Stats returns a point-in-time snapshot of Pacer counters and adaptive state.
func (p *Pacer) Stats() PacerStats {
	if p == nil {
		return PacerStats{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return PacerStats{
		Enabled:         p.enabled,
		PacedPackets:    p.pacedPackets.Load(),
		CurrentRateMbps: bpsToMbps(p.rateBps),
		LossRatio:       p.lastLossRatio,
		MinRTT:          p.minRTT,
		SRTT:            p.srtt,
		FloorActive:     p.floorActive,
	}
}

func mbpsToBps(mbps float64) float64 {
	return (mbps * 1_000_000.0) / 8.0
}

func bpsToMbps(bps float64) float64 {
	return (bps * 8.0) / 1_000_000.0
}
