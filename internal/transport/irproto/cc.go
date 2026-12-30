package irproto

import (
	"math"
	"time"

	"paqet/internal/irconfig"
)

const (
	defaultInitRateMbps          = 68.0
	defaultMultipathInitRateMbps = 28.0
	defaultMaxRateMbps           = 1000.0
	defaultMinSurvivalMbps       = 2.0
	defaultRescueSurvivalMbps    = 5.0

	bbrBwWindowRounds     = 10
	bbrRTpropWindow       = 10 * time.Second
	bbrStartupGain        = 1.25
	bbrDrainGain          = 0.85
	bbrCwndGain           = 2.0
	bbrStartupCwndGain    = 2.0
	bbrMinCwndPkts        = 16
	bbrInitCwndMinBytes   = 128 * 1024
	bbrInitCwndMaxBytes   = 1536 * 1024
	bbrMaxPaceBurstMs     = 10 * time.Millisecond
	bbrMaxSinglePaceWait  = 50 * time.Millisecond
	bbrLossFloorThreshold = 0.10
)

type bbrPhase uint8

const (
	bbrStartup bbrPhase = iota
	bbrDrain
	bbrProbeBW
)

var probeBWGains = [8]float64{1.10, 0.90, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

// bbrController implements a BBR-inspired delivery-rate congestion controller and
// smooth per-packet pacer driven by unambiguous monotonic PacketNum ACKs.
// All methods are called under Conn.mu (which is NEVER held while sleeping!).
type bbrController struct {
	profile          string
	pacingEnabled    bool
	maxRateBps       float64
	survivalFloorBps float64
	initRateBps      float64

	phase        bbrPhase
	cycleIdx     int
	cycleStartAt time.Time

	// Windowed BtlBw max filter (bytes/sec).
	roundCount         uint64
	nextRoundDelivered uint64
	bwSamples          [bbrBwWindowRounds]float64
	bwSampleIdx        int
	btlBwBps           float64
	fullPipeBw         float64
	fullPipeRounds     int

	// Unambiguous RTT tracking.
	minRTT      time.Duration
	minRTTStamp time.Time
	srtt        time.Duration
	rttVar      time.Duration
	latestRTT   time.Duration

	// Cumulative delivery tracking (exact Linux tcp_rate.c BBR delivery-rate sampling).
	deliveredBytes  uint64
	deliveredTime   time.Time
	firstSentAt     time.Time
	ackWinStartAt   time.Time
	ackWinBytes     uint64
	appLimitedUntil uint64 // deliveredBytes watermark marking app/flow-control-limited phase

	// Smooth virtual-clock per-packet pacer (no mutex held during sleep!).
	nextSendAt  time.Time
	pacingRate  float64
	cwndBytes   int
	floorActive bool
}

func newBBRController(cfg Config) *bbrController {
	maxMbps := cfg.MaxRateMbps
	if maxMbps <= 0 {
		maxMbps = defaultMaxRateMbps
	}
	isRescue := cfg.Profile == irconfig.ProfileRescue
	survMbps := cfg.MinSurvivalMbps
	if survMbps <= 0 {
		if isRescue {
			survMbps = defaultRescueSurvivalMbps
		} else {
			survMbps = defaultMinSurvivalMbps
		}
	}
	if survMbps > maxMbps {
		survMbps = maxMbps
	}

	initMbps := cfg.InitialRateMbps
	if initMbps <= 0 {
		isMulti := cfg.MultipathMode != "" && cfg.MultipathMode != irconfig.MultipathModeOff
		switch cfg.Profile {
		case irconfig.ProfileEco:
			initMbps = 30.0
		case irconfig.ProfileThroughput:
			if isMulti {
				initMbps = 45.0
			} else {
				initMbps = 85.0
			}
		case irconfig.ProfileRescue:
			initMbps = 25.0
		default:
			if isMulti {
				initMbps = defaultMultipathInitRateMbps
			} else {
				initMbps = defaultInitRateMbps
			}
		}
	}
	if initMbps > maxMbps {
		initMbps = maxMbps
	}
	if initMbps < survMbps {
		initMbps = survMbps
	}

	initBps := mbpsToBps(initMbps)
	// Because BBR smooths packet spacing with per-packet pacing, initial CWND can safely
	// span ~100ms of initRate without bursting small 128 KiB FIFO queues on shaped links.
	initCwnd := int(initBps * 0.10)
	if initCwnd < bbrInitCwndMinBytes {
		initCwnd = bbrInitCwndMinBytes
	}
	if initCwnd > bbrInitCwndMaxBytes {
		initCwnd = bbrInitCwndMaxBytes
	}
	return &bbrController{
		profile:          cfg.Profile,
		pacingEnabled:    cfg.PacingEnabled,
		maxRateBps:       mbpsToBps(maxMbps),
		survivalFloorBps: mbpsToBps(survMbps),
		initRateBps:      initBps,
		phase:            bbrStartup,
		pacingRate:       initBps,
		cwndBytes:        initCwnd,
		floorActive:      isRescue,
	}
}

// adjustForMultipath lowers an unmeasured Path 0 startup rate to the multipath initial
// rate once a second active path actually attaches, avoiding startup FIFO bursts on
// per-flow-shaped multi-path links while keeping single-path Path 0 uncapped at 68 Mbps.
func (b *bbrController) adjustForMultipath(cfg Config) {
	if b.btlBwBps > 0 || cfg.InitialRateMbps > 0 {
		return
	}
	mp := newBBRController(cfg)
	if mp.initRateBps < b.initRateBps {
		b.initRateBps = mp.initRateBps
		if b.pacingRate > mp.pacingRate {
			b.pacingRate = mp.pacingRate
		}
		if b.cwndBytes > mp.cwndBytes {
			b.cwndBytes = mp.cwndBytes
		}
	}
}

// OnPacketSent stamps Linux tcp_rate.c BBR delivery-rate baseline metadata onto an outgoing packet.
func (b *bbrController) OnPacketSent(now time.Time, bytesInFlight int) (delivBytes uint64, delivTime, firstSent time.Time) {
	if bytesInFlight == 0 {
		b.firstSentAt = now
		b.deliveredTime = now
	}
	if b.deliveredTime.IsZero() {
		b.deliveredTime = now
	}
	if b.firstSentAt.IsZero() {
		b.firstSentAt = now
	}
	return b.deliveredBytes, b.deliveredTime, b.firstSentAt
}

// MarkAppLimited marks the current delivery-rate sampling phase as application- or
// peer-flow-control-limited until all currently in-flight bytes have been delivered,
// so low-delivery intervals during stalls/idle-ramps never overwrite BtlBw downward.
func (b *bbrController) MarkAppLimited(bytesInFlight int) {
	inFlight := uint64(bytesInFlight)
	if inFlight == 0 {
		inFlight = 1
	}
	target := b.deliveredBytes + inFlight
	if target > b.appLimitedUntil {
		b.appLimitedUntil = target
	}
}

// IsAppLimited reports whether BBR is currently inside an app/flow-control-limited phase.
func (b *bbrController) IsAppLimited() bool {
	return b.appLimitedUntil > 0 && b.deliveredBytes < b.appLimitedUntil
}

// OnRTTSample updates RTprop (windowed minRTT), SRTT, and RTTVar from an unambiguous PacketNum ACK.
func (b *bbrController) OnRTTSample(now time.Time, rawRTT, ackDelay time.Duration) {
	if rawRTT <= 0 || rawRTT > 30*time.Second {
		return
	}
	adjRTT := rawRTT
	if ackDelay > 0 && ackDelay < rawRTT {
		cand := rawRTT - ackDelay
		if b.minRTT == 0 || cand >= b.minRTT {
			adjRTT = cand
		}
	}
	if adjRTT < time.Millisecond {
		adjRTT = time.Millisecond
	}
	b.latestRTT = adjRTT

	if b.minRTT == 0 || adjRTT <= b.minRTT || now.Sub(b.minRTTStamp) >= bbrRTpropWindow {
		b.minRTT = adjRTT
		b.minRTTStamp = now
	}

	if b.srtt == 0 {
		b.srtt = adjRTT
		b.rttVar = adjRTT / 2
	} else {
		diff := b.srtt - adjRTT
		if diff < 0 {
			diff = -diff
		}
		b.rttVar = (b.rttVar*3 + diff) / 4
		b.srtt = (b.srtt*7 + adjRTT) / 8
	}
}

// OnAck updates BtlBw delivery-rate estimate, phase state machine, pacingRate, and cwnd.
func (b *bbrController) OnAck(
	now time.Time,
	newlyDelivered uint64,
	sampleSentAt time.Time,
	sampleFirstSentAt time.Time,
	sampleDelivAtSend uint64,
	sampleDelivTimeAtSend time.Time,
	isAppLimited bool,
	bytesInFlight int,
	lossRate float64,
	fecRatio float64,
	maxPktSize int,
) {
	if newlyDelivered == 0 {
		return
	}
	effectiveAppLimited := isAppLimited || (b.appLimitedUntil > 0 && sampleDelivAtSend < b.appLimitedUntil)
	b.deliveredBytes += newlyDelivered
	if b.appLimitedUntil > 0 && b.deliveredBytes >= b.appLimitedUntil {
		b.appLimitedUntil = 0
	}
	b.deliveredTime = now
	if !sampleSentAt.IsZero() {
		b.firstSentAt = sampleSentAt
	}

	// 1. Exact BBR delivery rate: delivDelta / max(send_elapsed, ack_elapsed).
	var deliveryRate float64
	if !sampleSentAt.IsZero() && !sampleDelivTimeAtSend.IsZero() && b.deliveredBytes > sampleDelivAtSend {
		sendElapsed := sampleSentAt.Sub(sampleFirstSentAt)
		ackElapsed := now.Sub(sampleDelivTimeAtSend)
		interval := ackElapsed
		if sendElapsed > interval {
			interval = sendElapsed
		}
		if interval >= 40*time.Millisecond {
			delivDelta := b.deliveredBytes - sampleDelivAtSend
			deliveryRate = float64(delivDelta) / interval.Seconds()
		}
	}

	// 2. Bootstrap fallback ACK-arrival window rate ONLY when exact tcp_rate.c hasn't
	// produced a sample yet (prevents 15ms ACK-compression spikes from overestimating
	// BtlBw and overflowing small 128 KiB FIFO queues on shaped links!).
	if b.ackWinStartAt.IsZero() {
		b.ackWinStartAt = now
		b.ackWinBytes = 0
	} else {
		b.ackWinBytes += newlyDelivered
		winDur := now.Sub(b.ackWinStartAt)
		if winDur >= 40*time.Millisecond {
			if deliveryRate == 0 && b.btlBwBps == 0 {
				deliveryRate = float64(b.ackWinBytes) / winDur.Seconds()
			}
			b.ackWinStartAt = now
			b.ackWinBytes = 0
		}
	}

	// Advance RTT round counter strictly ONCE per full RTT (BBR spec §4.1.1.3).
	// Do NOT expire/zero bwSamples slots during app-limited or flow-control-blocked rounds
	// so idle/stalled pauses never erase high-BDP BtlBw history!
	newRound := false
	if sampleDelivAtSend >= b.nextRoundDelivered {
		b.roundCount++
		b.nextRoundDelivered = b.deliveredBytes
		newRound = true
		if !effectiveAppLimited {
			b.bwSamples[b.roundCount%bbrBwWindowRounds] = 0
		}
	}

	// Update 10-RTT-round windowed max BtlBw (BBR spec §4.1.1):
	// Each slot holds the maximum delivery rate observed within that RTT round,
	// so brief Drain (0.85x) slots NEVER overwrite Probe-Up gains within 10 rounds!
	// App-limited / flow-control-blocked samples must NEVER overwrite BtlBw downward.
	acceptSample := !effectiveAppLimited
	if !acceptSample {
		if b.btlBwBps > 0 {
			acceptSample = deliveryRate >= b.btlBwBps
		} else {
			acceptSample = deliveryRate >= b.initRateBps
		}
	}
	if deliveryRate > 0 && acceptSample {
		if deliveryRate > b.maxRateBps {
			deliveryRate = b.maxRateBps
		}
		slot := b.roundCount % bbrBwWindowRounds
		if deliveryRate > b.bwSamples[slot] {
			b.bwSamples[slot] = deliveryRate
		}
		maxBw := 0.0
		for _, s := range b.bwSamples {
			if s > maxBw {
				maxBw = s
			}
		}
		b.btlBwBps = maxBw
	}

	// Queue buildup detection (sensitive to small 128 KiB WAN FIFO queues without false drains on jitter).
	queueInflated := b.minRTT > 0 && b.latestRTT > b.minRTT+14*time.Millisecond &&
		float64(b.latestRTT) > float64(b.minRTT)*1.12

	// Update BBR phase state machine.
	switch b.phase {
	case bbrStartup:
		if queueInflated {
			b.phase = bbrDrain
			b.cycleStartAt = now
		} else if newRound && b.btlBwBps > 0 && !effectiveAppLimited {
			if b.btlBwBps >= b.fullPipeBw*1.12 {
				b.fullPipeBw = b.btlBwBps
				b.fullPipeRounds = 0
			} else {
				b.fullPipeRounds++
				if b.fullPipeRounds >= 3 {
					b.phase = bbrDrain
					b.cycleStartAt = now
				}
			}
		}
	case bbrDrain:
		rtprop := b.effectiveRTprop()
		bdp := int(b.btlBwBps * rtprop.Seconds())
		if !queueInflated && (bytesInFlight <= bdp || now.Sub(b.cycleStartAt) >= rtprop/2) {
			b.phase = bbrProbeBW
			b.cycleIdx = 2 // Enter steady 1.0x cruise
			b.cycleStartAt = now
		}
	case bbrProbeBW:
		rtprop := b.effectiveRTprop()
		if now.Sub(b.cycleStartAt) >= rtprop {
			b.cycleIdx = (b.cycleIdx + 1) % len(probeBWGains)
			b.cycleStartAt = now
		}
		// If queue inflates during probe-up or cruise, immediately step into drain slot
		// so a slightly elevated BtlBw sample never causes sustained FIFO tail-drops.
		if queueInflated && b.cycleIdx != 1 {
			b.cycleIdx = 1
			b.cycleStartAt = now
		}
	}

	b.recomputeRates(lossRate, fecRatio, maxPktSize)
}

func (b *bbrController) effectiveRTprop() time.Duration {
	if b.minRTT > 0 {
		return b.minRTT
	}
	if b.srtt > 0 {
		return b.srtt
	}
	return 80 * time.Millisecond
}

func (b *bbrController) recomputeRates(lossRate, fecRatio float64, maxPktSize int) {
	if maxPktSize <= 0 {
		maxPktSize = 1320
	}

	baseBw := b.btlBwBps
	hasMeasuredBw := baseBw > 0
	if !hasMeasuredBw {
		baseBw = b.initRateBps
	}

	var pacingGain, cwndGain float64
	switch b.phase {
	case bbrStartup:
		if hasMeasuredBw {
			pacingGain = bbrStartupGain
		} else {
			// Gentle RTT-0 launch before first BtlBw measurement prevents tail-drop bursts
			// on shaped 20-35 Mbps links with small 128 KiB router buffers.
			pacingGain = 1.0
		}
		cwndGain = bbrStartupCwndGain
	case bbrDrain:
		pacingGain = bbrDrainGain
		cwndGain = bbrCwndGain
	default:
		pacingGain = probeBWGains[b.cycleIdx]
		cwndGain = bbrCwndGain
	}

	// Compensate wire pacing cleanly for residual unrecovered random loss so goodput
	// stays high without overflowing small 128 KiB WAN FIFO queues.
	// When FEC is active, most isolated drops are recovered & ACKed (and their parity share
	// is already included in BtlBw), so only residual unrecovered loss needs headroom.
	rate := baseBw * pacingGain
	if b.phase == bbrProbeBW && b.cycleIdx >= 2 && lossRate > 0.01 && lossRate < 0.20 {
		var headroom float64
		if fecRatio > 0 {
			headroom = 1.0 + math.Min(lossRate*0.40, 0.04)
		} else {
			headroom = 1.0 + math.Min(lossRate, 0.12)
		}
		rate = baseBw * headroom
	}

	// Brutal Minimum Survival Floor (Emergency blackout mode or >=10% loss).
	floorActive := b.profile == irconfig.ProfileRescue || lossRate >= bbrLossFloorThreshold
	b.floorActive = floorActive
	if floorActive && rate < b.survivalFloorBps {
		rate = b.survivalFloorBps
	}
	if rate > b.maxRateBps {
		rate = b.maxRateBps
	}
	if rate < mbpsToBps(0.5) {
		rate = mbpsToBps(0.5)
	}
	b.pacingRate = rate

	rtprop := b.effectiveRTprop()
	bdp := baseBw * rtprop.Seconds()
	cwnd := int(bdp * cwndGain)

	// Under survival floor, guarantee cwnd can hold at least 2.5x floor BDP.
	if floorActive {
		floorCwnd := int(b.survivalFloorBps * math.Max(rtprop.Seconds(), 0.10) * 2.5)
		if cwnd < floorCwnd {
			cwnd = floorCwnd
		}
	}

	minCwnd := bbrMinCwndPkts * maxPktSize
	if cwnd < minCwnd {
		cwnd = minCwnd
	}
	// Cap cwnd at a generous 8 MiB ceiling.
	const maxCwnd = 8 * 1024 * 1024
	if cwnd > maxCwnd {
		cwnd = maxCwnd
	}
	b.cwndBytes = cwnd
}

// CanSend reports whether bytesInFlight fits inside the congestion window.
func (b *bbrController) CanSend(bytesInFlight int) bool {
	return bytesInFlight < b.cwndBytes
}

// PaceDelay returns how long the caller must wait (after releasing Conn.mu!) before
// transmitting a data packet of wireBytes. Returns 0 when ready to transmit now.
func (b *bbrController) PaceDelay(now time.Time, wireBytes int) time.Duration {
	if !b.pacingEnabled || b.pacingRate <= 0 || wireBytes <= 0 {
		return 0
	}
	if b.nextSendAt.IsZero() || now.After(b.nextSendAt) {
		return 0
	}
	wait := b.nextSendAt.Sub(now)
	// Allow bounded burst slack (<= 10ms) to absorb Linux VM timer wakeup jitter without starving upload throughput.
	if wait <= bbrMaxPaceBurstMs {
		return 0
	}
	if wait > bbrMaxSinglePaceWait {
		wait = bbrMaxSinglePaceWait
	}
	return wait
}

// CommitPacedSend advances the virtual pacer departure clock after a packet is sent.
func (b *bbrController) CommitPacedSend(now time.Time, wireBytes int) {
	if !b.pacingEnabled || b.pacingRate <= 0 || wireBytes <= 0 {
		return
	}
	dur := time.Duration(float64(wireBytes) / b.pacingRate * float64(time.Second))
	if b.nextSendAt.IsZero() || now.After(b.nextSendAt.Add(bbrMaxPaceBurstMs)) {
		b.nextSendAt = now.Add(dur)
	} else {
		b.nextSendAt = b.nextSendAt.Add(dur)
	}
}

// PTO computes the RFC 9002 Probe Timeout duration.
func (b *bbrController) PTO(ptoCount uint32) time.Duration {
	srtt := b.srtt
	if srtt <= 0 {
		srtt = 100 * time.Millisecond
	}
	rttVar := b.rttVar
	if rttVar < time.Millisecond {
		rttVar = time.Millisecond
	}
	pto := srtt + 4*rttVar + 10*time.Millisecond
	if pto < 30*time.Millisecond {
		pto = 30 * time.Millisecond
	}
	shift := ptoCount
	if shift > 6 {
		shift = 6
	}
	pto <<= shift
	if pto > 2*time.Second {
		pto = 2 * time.Second
	}
	return pto
}

func (b *bbrController) LossTimeThreshold(isFECProtected bool) time.Duration {
	rtt := b.srtt
	if b.latestRTT > rtt {
		rtt = b.latestRTT
	}
	if rtt <= 0 {
		rtt = 100 * time.Millisecond
	}
	if isFECProtected {
		// Give FEC parity shard + 0-RTT recovery ACK sufficient time to return before
		// time-based loss fires (pktThresh = fecK+2 still triggers fast surgical retransmit
		// if 2+ drops in a group defeat XOR parity!).
		th := (rtt*5)/4 + 25*time.Millisecond
		if th < 40*time.Millisecond {
			th = 40 * time.Millisecond
		}
		return th
	}
	th := (rtt * 9) / 8
	if th < time.Millisecond {
		th = time.Millisecond
	}
	return th
}

func (b *bbrController) BtlBwMbps() float64 {
	if b.btlBwBps > 0 {
		return bpsToMbps(b.btlBwBps)
	}
	return bpsToMbps(b.pacingRate)
}

func mbpsToBps(mbps float64) float64 {
	return (mbps * 1_000_000.0) / 8.0
}

func bpsToMbps(bps float64) float64 {
	return (bps * 8.0) / 1_000_000.0
}
