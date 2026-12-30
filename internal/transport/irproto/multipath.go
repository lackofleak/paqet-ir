package irproto

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"paqet/internal/irconfig"
)

const (
	pathAttachDomain = "paqet-ir-v25-path-attach"
	pathAckDomain    = "paqet-ir-v25-path-ack"

	pathAttachRetryInit   = 60 * time.Millisecond
	pathAttachRetryMax    = 250 * time.Millisecond
	pathProbeInterval     = 2 * time.Second
	pathLossWindowPkts    = 20
	pathDegradeMinSamples = 20
	pathDegradeLossThresh = 0.15
	pathRecoverLossThresh = 0.08

	redundantEngageLoss = 0.10
	redundantExitLoss   = 0.07
)

var (
	ErrPathAuthRequired  = errors.New("irproto: path authentication secret is required for multipath")
	ErrMaxPathsReached   = errors.New("irproto: maximum concurrent subflow paths reached")
	ErrServerAttachOnly  = errors.New("irproto: AttachPath is only supported on client connections")
	ErrInvalidPathTarget = errors.New("irproto: invalid path PacketConn or remote address")
)

// BatchPacketConn is optionally implemented by high-throughput PacketConns
// (such as *wire.StealthPacketConn) to coalesce bursts and flush them via sendmmsg(2).
type BatchPacketConn interface {
	WriteBatchTo(pkts [][]byte, addr net.Addr) (int, error)
}

// LossObserverPacketConn is optionally implemented by *wire.StealthPacketConn so
// irproto can report live rolling loss rates to guard adaptive burst record coalescing.
type LossObserverPacketConn interface {
	SetFlowLossRate(remote netip.AddrPort, lossRate float64)
}

// PathStats exposes live per-subflow telemetry for ConnStats, PoolStats, and GET /status.
type PathStats struct {
	PathID    uint8
	Family    string
	SRTTMs    float64
	MinRTTMs  float64
	LossRate  float64
	BtlBwMbps float64
	TxPackets uint64
	Active    bool
	Degraded  bool
}

type pathState struct {
	id         uint8
	family     string
	pktConn    net.PacketConn
	remoteAddr net.Addr
	remoteAP   netip.AddrPort
	ownRxLoop  bool

	cc *bbrController

	nextPathSeq         uint32
	largestAckedPathSeq uint32
	hasLargestAcked     bool
	bytesInFlight       int

	txPackets     uint64
	totalOutcomes uint64
	winAcked      uint32
	winLost       uint32
	lossEWMA      float64
	lossInit      bool

	active         bool
	degraded       bool
	degradedByLoss bool
	lastRx         time.Time
	lastAckAt      time.Time
	lastProbeAt    time.Time

	ackCh   chan struct{}
	ackOnce sync.Once
}

func newPathState(id uint8, family string, pktConn net.PacketConn, remoteAddr net.Addr, ownRxLoop bool, cc *bbrController, active bool) *pathState {
	if family == "" {
		family = inferAddrFamily(remoteAddr)
	}
	var ap netip.AddrPort
	if remoteAddr != nil {
		if ua, ok := remoteAddr.(*net.UDPAddr); ok && ua != nil {
			ap = ua.AddrPort()
			if ap.IsValid() {
				ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			}
		} else if parsed, err := netip.ParseAddrPort(remoteAddr.String()); err == nil {
			ap = netip.AddrPortFrom(parsed.Addr().Unmap(), parsed.Port())
		}
	}
	return &pathState{
		id:          id,
		family:      family,
		pktConn:     pktConn,
		remoteAddr:  remoteAddr,
		remoteAP:    ap,
		ownRxLoop:   ownRxLoop,
		cc:          cc,
		nextPathSeq: 1,
		active:      active,
		ackCh:       make(chan struct{}),
	}
}

func (p *pathState) markAcked() {
	p.ackOnce.Do(func() {
		close(p.ackCh)
	})
}

func (p *pathState) effectiveRTT() time.Duration {
	if p.cc != nil {
		if p.cc.srtt > 0 {
			return p.cc.srtt
		}
		if p.cc.minRTT > 0 {
			return p.cc.minRTT
		}
	}
	return 80 * time.Millisecond
}

func (p *pathState) observeOutcome(acked bool) {
	p.totalOutcomes++
	if acked {
		p.winAcked++
	} else {
		p.winLost++
	}
	total := p.winAcked + p.winLost
	if total >= pathLossWindowPkts {
		sample := float64(p.winLost) / float64(total)
		if !p.lossInit {
			p.lossEWMA = sample
			p.lossInit = true
		} else {
			p.lossEWMA = 0.50*p.lossEWMA + 0.50*sample
		}
		p.winAcked = 0
		p.winLost = 0
	}
}

func (p *pathState) effectiveLossRate() float64 {
	r := p.lossEWMA
	if p.winLost > 0 {
		denom := p.winAcked + p.winLost
		if denom < pathLossWindowPkts {
			denom = pathLossWindowPkts
		}
		inst := float64(p.winLost) / float64(denom)
		if inst > r {
			r = inst
		}
	}
	return r
}

func inferAddrFamily(addr net.Addr) string {
	if addr == nil {
		return irconfig.ModeIPv4
	}
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		if ap := ua.AddrPort(); ap.IsValid() && ap.Addr().Unmap().Is6() {
			return irconfig.ModeIPv6
		}
		return irconfig.ModeIPv4
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil && ap.Addr().Unmap().Is6() {
		return irconfig.ModeIPv6
	}
	return irconfig.ModeIPv4
}

func generateSessionID() uint64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])
		v := binary.BigEndian.Uint64(b[:])
		if v != 0 {
			return v
		}
	}
}

func computePathAuthTag(secret []byte, domain string, sessionID uint64, pathID uint8) [pathAuthTagLen]byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(domain))
	var meta [9]byte
	binary.BigEndian.PutUint64(meta[0:8], sessionID)
	meta[8] = pathID
	_, _ = mac.Write(meta[:])
	sum := mac.Sum(nil)
	var tag [pathAuthTagLen]byte
	copy(tag[:], sum[:pathAuthTagLen])
	return tag
}

func verifyPathAuthTag(secret []byte, domain string, sessionID uint64, pathID uint8, got [pathAuthTagLen]byte) bool {
	if len(secret) == 0 || sessionID == 0 || pathID >= MaxPaths {
		return false
	}
	want := computePathAuthTag(secret, domain, sessionID, pathID)
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func buildPathAuthPacket(pktNum uint32, pathID uint8, frameType byte, f pathAuthFrame) []byte {
	out := encodePacketHeader(make([]byte, 0, basePktHeaderLen+pathAuthFrameTotal), packetHeader{
		AckEliciting: false,
		PathID:       pathID,
		PacketNum:    pktNum,
	})
	if frameType == frameTypePathAck {
		out = appendPathAckFrame(out, f)
	} else {
		out = appendPathAttachFrame(out, f)
	}
	return out
}

// extractPathAttachFrame inspects a raw irproto packet to see if it carries a FramePathAttach
// (used by Listener.dispatch for fail-closed authenticated subflow attachment).
func extractPathAttachFrame(raw []byte) (packetHeader, pathAuthFrame, bool) {
	hdr, bodyOff, err := decodePacketHeader(raw)
	if err != nil || hdr.PacketNum == 0 || bodyOff >= len(raw) {
		return packetHeader{}, pathAuthFrame{}, false
	}
	body := raw[bodyOff:]
	if len(body) >= pathAuthFrameTotal && body[0] == frameTypePathAttach {
		if pf, _, ok := decodePathAuthFrame(body[1:]); ok {
			return hdr, pf, true
		}
	}
	return packetHeader{}, pathAuthFrame{}, false
}

// SessionID returns the 64-bit multipath session identifier for this Conn.
func (c *Conn) SessionID() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionID
}

// ActivePathCount returns the number of currently active subflow paths (1..8).
func (c *Conn) ActivePathCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activePathCountLocked()
}

// AttachPath securely attaches a secondary PacketConn subflow (e.g., an additional IPv6 /64
// source address or bonded IPv4 path) to this client Conn via the HMAC-SHA256 authenticated
// FramePathAttach / FramePathAck handshake.
func (c *Conn) AttachPath(ctx context.Context, pktConn net.PacketConn, remoteAddr net.Addr, family string) (uint8, error) {
	if c.closed.Load() {
		return 0, ErrConnClosed
	}
	if c.isServer {
		return 0, ErrServerAttachOnly
	}
	if pktConn == nil || remoteAddr == nil {
		return 0, ErrInvalidPathTarget
	}
	if len(c.cfg.PathAuthSecret) == 0 {
		return 0, ErrPathAuthRequired
	}
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return 0, ErrConnClosed
	}
	if c.sessionID == 0 {
		c.sessionID = generateSessionID()
	}
	sessID := c.sessionID

	pathID := uint8(0)
	for i := uint8(1); i < MaxPaths; i++ {
		if c.paths[i] == nil {
			pathID = i
			break
		}
	}
	if pathID == 0 {
		c.mu.Unlock()
		return 0, ErrMaxPathsReached
	}

	p0 := c.paths[0]
	p0NeedReg := !c.path0Registered
	ps := newPathState(pathID, family, pktConn, remoteAddr, true, newBBRController(c.cfg), false)
	c.paths[pathID] = ps
	c.mu.Unlock()

	// Start dedicated RX loop for this secondary subflow.
	c.wg.Add(1)
	go c.rxLoopForPath(ps)

	tag0 := computePathAuthTag(c.cfg.PathAuthSecret, pathAttachDomain, sessID, 0)
	tagK := computePathAuthTag(c.cfg.PathAuthSecret, pathAttachDomain, sessID, pathID)

	sendAttach := func(target *pathState, pid uint8, tag [pathAuthTagLen]byte) {
		c.mu.Lock()
		pktNum := c.nextPktNum
		c.nextPktNum++
		c.mu.Unlock()
		pkt := buildPathAuthPacket(pktNum, pid, frameTypePathAttach, pathAuthFrame{
			PathID:    pid,
			SessionID: sessID,
			Tag:       tag,
		})
		_, _ = target.pktConn.WriteTo(pkt, target.remoteAddr)
	}

	// Immediately transmit Path 0 registration (if needed) and Path K attach frames.
	if p0NeedReg && p0 != nil {
		sendAttach(p0, 0, tag0)
	}
	sendAttach(ps, pathID, tagK)

	retryDur := pathAttachRetryInit
	timer := time.NewTimer(retryDur)
	defer timer.Stop()

	for {
		select {
		case <-ps.ackCh:
			c.mu.Lock()
			ps.active = true
			if c.cfg.MultipathMode == "" || c.cfg.MultipathMode == irconfig.MultipathModeOff {
				c.cfg.MultipathMode = irconfig.MultipathModeAuto
			}
			if c.paths[0] != nil && c.paths[0].cc != nil {
				c.paths[0].cc.adjustForMultipath(c.cfg)
			}
			c.mu.Unlock()
			c.wakeTX()
			return pathID, nil

		case <-c.closeCh:
			return 0, ErrConnClosed

		case <-ctx.Done():
			c.mu.Lock()
			if c.paths[pathID] == ps {
				c.paths[pathID] = nil
			}
			c.mu.Unlock()
			_ = pktConn.SetReadDeadline(time.Now())
			return 0, ctx.Err()

		case <-timer.C:
			c.mu.Lock()
			needP0 := !c.path0Registered
			c.mu.Unlock()
			if needP0 && p0 != nil {
				sendAttach(p0, 0, tag0)
			}
			sendAttach(ps, pathID, tagK)
			retryDur = retryDur * 3 / 2
			if retryDur > pathAttachRetryMax {
				retryDur = pathAttachRetryMax
			}
			timer.Reset(retryDur)
		}
	}
}

func (c *Conn) rxLoopForPath(ps *pathState) {
	defer c.wg.Done()
	buf := make([]byte, 65536)
	for {
		if c.closed.Load() {
			return
		}
		c.mu.Lock()
		stillAttached := c.paths[ps.id] == ps
		c.mu.Unlock()
		if !stillAttached {
			return
		}

		n, _, err := ps.pktConn.ReadFrom(buf)
		if err != nil {
			if c.closed.Load() {
				return
			}
			c.mu.Lock()
			stillAttached = c.paths[ps.id] == ps
			c.mu.Unlock()
			if !stillAttached {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Secondary PacketConn closed permanently: mark path degraded/inactive without closing Conn!
			c.mu.Lock()
			if c.paths[ps.id] == ps {
				ps.degraded = true
				ps.active = false
			}
			c.mu.Unlock()
			c.wakeTX()
			return
		}
		if n > 0 {
			c.handlePacketOnPath(buf[:n], ps.id, ps.remoteAddr)
		}
	}
}

// registerServerPath binds an authenticated secondary client remote address to pathID on a Kharej Conn.
func (c *Conn) registerServerPath(pathID uint8, remoteAddr net.Addr) *pathState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pathID == 0 || pathID >= MaxPaths || remoteAddr == nil {
		return nil
	}
	if cur := c.paths[pathID]; cur != nil && cur.remoteAddr != nil && cur.remoteAddr.String() == remoteAddr.String() {
		cur.active = true
		cur.degraded = false
		cur.degradedByLoss = false
		return cur
	}
	ps := newPathState(pathID, inferAddrFamily(remoteAddr), c.pktConn, remoteAddr, false, newBBRController(c.cfg), true)
	c.paths[pathID] = ps
	if c.cfg.MultipathMode == "" || c.cfg.MultipathMode == irconfig.MultipathModeOff {
		c.cfg.MultipathMode = irconfig.MultipathModeAuto
	}
	if c.paths[0] != nil && c.paths[0].cc != nil {
		c.paths[0].cc.adjustForMultipath(c.cfg)
	}
	return ps
}

func (c *Conn) lookupPathByRemoteLocked(addr net.Addr) uint8 {
	if addr == nil {
		return 0
	}
	key := addr.String()
	for i := uint8(0); i < MaxPaths; i++ {
		if p := c.paths[i]; p != nil && p.remoteAddr != nil && p.remoteAddr.String() == key {
			return i
		}
	}
	return 0
}

func (c *Conn) activePathCountLocked() int {
	n := 0
	for i := 0; i < MaxPaths; i++ {
		if p := c.paths[i]; p != nil && p.active {
			n++
		}
	}
	return n
}

func (c *Conn) isMultiPathLocked() bool {
	return c.activePathCountLocked() > 1
}

// shouldDuplicateLocked reports whether redundant multi-path duplication is active
// (explicit "redundant" mode, or "auto" in rescue profile / when all active paths experience >= 10% loss).
func (c *Conn) shouldDuplicateLocked() bool {
	if !c.isMultiPathLocked() {
		return false
	}
	mode := c.cfg.MultipathMode
	switch mode {
	case irconfig.MultipathModeRedundant:
		return true
	case irconfig.MultipathModeStripe, irconfig.MultipathModeOff:
		return false
	default: // "auto" or unset with multiple active paths
		if c.cfg.Profile == irconfig.ProfileRescue {
			return true
		}
		// Check whether all active non-degraded paths exceed loss hysteresis thresholds.
		healthy := 0
		highLoss := 0
		lowLoss := 0
		for i := 0; i < MaxPaths; i++ {
			p := c.paths[i]
			if p == nil || !p.active || p.degraded {
				continue
			}
			healthy++
			lr := p.effectiveLossRate()
			if p.lossInit && lr >= redundantEngageLoss {
				highLoss++
			}
			if !p.lossInit || lr < redundantExitLoss {
				lowLoss++
			}
		}
		if healthy < 2 {
			c.autoRedundant = false
			return false
		}
		if !c.autoRedundant && highLoss == healthy {
			c.autoRedundant = true
		} else if c.autoRedundant && lowLoss > 0 {
			c.autoRedundant = false
		}
		return c.autoRedundant
	}
}

// selectTopTwoPathsLocked selects up to 2 distinct active paths ordered by health and lowest SRTT.
func (c *Conn) selectTopTwoPathsLocked() (*pathState, *pathState) {
	var best1, best2 *pathState
	score := func(p *pathState) float64 {
		s := p.effectiveRTT().Seconds() * (1.0 + 4.0*p.effectiveLossRate())
		if p.degraded {
			s += 100.0
		}
		return s
	}
	for i := 0; i < MaxPaths; i++ {
		p := c.paths[i]
		if p == nil || !p.active {
			continue
		}
		sc := score(p)
		if best1 == nil || sc < score(best1) {
			best2 = best1
			best1 = p
		} else if best2 == nil || sc < score(best2) {
			best2 = p
		}
	}
	return best1, best2
}

// selectControlPathLocked selects the best healthy path for Tier-0 ACK/control packets.
func (c *Conn) selectControlPathLocked() *pathState {
	if !c.isMultiPathLocked() {
		return c.paths[0]
	}
	// Prefer the path that most recently delivered an inbound packet (natural symmetric routing
	// & instant ACK redirection when Path 0 is blackholed!).
	if c.lastRxPathID < MaxPaths {
		if p := c.paths[c.lastRxPathID]; p != nil && p.active && !p.degraded {
			return p
		}
	}
	best1, _ := c.selectTopTwoPathsLocked()
	if best1 != nil {
		return best1
	}
	return c.paths[0]
}

// selectTier1PathLocked selects the lowest-latency healthy active path for Tier-1 interactive traffic.
func (c *Conn) selectTier1PathLocked() *pathState {
	if !c.isMultiPathLocked() {
		return c.paths[0]
	}
	best1, _ := c.selectTopTwoPathsLocked()
	if best1 != nil {
		return best1
	}
	return c.paths[0]
}

// selectBulkPathLocked implements the Active-Active weighted earliest-delivery (BtlBw / SRTT)
// scheduler across all healthy active paths. Returns (chosenPath, minPaceWait, anyCanSend).
func (c *Conn) selectBulkPathLocked(now time.Time, pktSize int) (*pathState, time.Duration, bool) {
	if !c.isMultiPathLocked() {
		p0 := c.paths[0]
		if !p0.cc.CanSend(p0.bytesInFlight) {
			return nil, 0, false
		}
		w := p0.cc.PaceDelay(now, pktSize)
		if w > 0 {
			return nil, w, true
		}
		return p0, 0, true
	}

	// Count non-degraded active paths; if all are degraded, allow all active paths as fallback.
	nonDegraded := 0
	for i := 0; i < MaxPaths; i++ {
		if p := c.paths[i]; p != nil && p.active && !p.degraded {
			nonDegraded++
		}
	}
	allowDegraded := nonDegraded == 0

	var (
		bestPath    *pathState
		bestScore   = math.MaxFloat64
		minPaceWait time.Duration
		anyCanSend  bool
	)

	for i := 0; i < MaxPaths; i++ {
		p := c.paths[i]
		if p == nil || !p.active {
			continue
		}
		if p.degraded && !allowDegraded {
			continue
		}
		if !p.cc.CanSend(p.bytesInFlight) {
			continue
		}
		anyCanSend = true
		if w := p.cc.PaceDelay(now, pktSize); w > 0 {
			if minPaceWait == 0 || w < minPaceWait {
				minPaceWait = w
			}
			continue
		}

		// Earliest projected delivery time weighted by (BtlBw / SRTT) and live loss penalty:
		// Lower bytesInFlight / (BtlBw / SRTT) gets scheduled next, naturally striping
		// proportionally to each path's BtlBw / SRTT capacity!
		srttSec := p.effectiveRTT().Seconds()
		if srttSec < 0.005 {
			srttSec = 0.005
		}
		rateBps := p.cc.pacingRate
		if rateBps < mbpsToBps(1.0) {
			rateBps = mbpsToBps(1.0)
		}
		// Weight = BtlBw / SRTT -> inverse weight = SRTT / BtlBw.
		// Projected delivery time = srttSec + bytesInFlight/rateBps, penalized by loss rate.
		lossPenalty := 1.0 + 4.0*p.effectiveLossRate()
		sc := (srttSec + float64(p.bytesInFlight)/rateBps) * lossPenalty
		if sc < bestScore {
			bestScore = sc
			bestPath = p
		}
	}

	if bestPath != nil {
		return bestPath, 0, true
	}
	return nil, minPaceWait, anyCanSend
}

// checkPathStallsLocked detects single-path blackholes within < 1 RTT–2 RTT while another
// active path remains healthy, immediately marking the stalled path degraded and rescuing
// its stranded in-flight frames onto healthy paths (0 dropped TCP streams!).
func (c *Conn) checkPathStallsLocked(now time.Time) bool {
	if !c.isMultiPathLocked() || len(c.sentOrder) == 0 {
		return false
	}

	// Find oldest unacked single-path packet per path.
	var oldest [MaxPaths]*sentPacket
	for _, sp := range c.sentOrder {
		if sp.hasDup {
			continue
		}
		if sp.pathID < MaxPaths && oldest[sp.pathID] == nil {
			oldest[sp.pathID] = sp
		}
	}

	// Determine which active paths look healthy (no stalled packet and not already degraded).
	healthyOther := func(exclude uint8) bool {
		for i := uint8(0); i < MaxPaths; i++ {
			if i == exclude {
				continue
			}
			p := c.paths[i]
			if p == nil || !p.active || p.degraded {
				continue
			}
			if oldest[i] == nil {
				return true
			}
			th := pathStallThreshold(p)
			if now.Sub(oldest[i].sentAt) < th {
				return true
			}
		}
		return false
	}

	rescued := false
	for pid := uint8(0); pid < MaxPaths; pid++ {
		p := c.paths[pid]
		if p == nil || !p.active || p.degraded || oldest[pid] == nil {
			continue
		}
		th := pathStallThreshold(p)
		if now.Sub(oldest[pid].sentAt) < th {
			continue
		}
		// Only declare a path stalled/blackholed if NO packet on this path has been
		// acknowledged within the stall threshold (prevents false mass-retransmit storms
		// when a single packet is dropped on an otherwise healthy high-speed path!).
		if !p.lastAckAt.IsZero() && now.Sub(p.lastAckAt) < th {
			continue
		}
		// Only trigger aggressive single-path degradation when another healthy path is alive.
		if !healthyOther(pid) {
			continue
		}

		p.degraded = true
		p.degradedByLoss = false
		p.lastProbeAt = now
		p.lossEWMA = 1.0
		p.lossInit = true

		// Rescue all stranded packets on the blackholed path immediately!
		kept := c.sentOrder[:0]
		for _, sp := range c.sentOrder {
			if !sp.hasDup && sp.pathID == pid {
				delete(c.sentByNum, sp.pktNum)
				c.bytesInFlight -= sp.wireBytes
				if c.bytesInFlight < 0 {
					c.bytesInFlight = 0
				}
				p.bytesInFlight -= sp.wireBytes
				if p.bytesInFlight < 0 {
					p.bytesInFlight = 0
				}
				c.requeueLostFramesLocked(sp.frames)
				c.retransPkts.Add(1)
				rescued = true
				continue
			}
			kept = append(kept, sp)
		}
		c.sentOrder = kept
	}
	return rescued
}

func pathStallThreshold(p *pathState) time.Duration {
	rtt := p.effectiveRTT()
	th := rtt*2 + 40*time.Millisecond
	if th < 200*time.Millisecond {
		th = 200 * time.Millisecond
	}
	if th > 500*time.Millisecond {
		th = 500 * time.Millisecond
	}
	return th
}

func (c *Conn) otherHealthyActivePathLocked(exclude uint8) bool {
	for i := uint8(0); i < MaxPaths; i++ {
		if i == exclude {
			continue
		}
		if p := c.paths[i]; p != nil && p.active && !p.degraded {
			return true
		}
	}
	return false
}

// updatePathLossDegradationLocked promotes a subflow to degraded=true promptly when its
// rolling loss rate reaches >= pathDegradeLossThresh (15%) over >= pathDegradeMinSamples (20)
// packets so bulk traffic shifts away from a bleeding path, and clears degraded=false with
// hysteresis once loss drops below pathRecoverLossThresh (8%). Never marks ALL paths degraded
// simultaneously when only 1 healthy path remains.
func (c *Conn) updatePathLossDegradationLocked(p *pathState, now time.Time) {
	if p == nil || !p.active || !c.isMultiPathLocked() {
		return
	}
	if p.totalOutcomes < pathDegradeMinSamples {
		return
	}
	lr := p.effectiveLossRate()
	if !p.degraded {
		if lr >= pathDegradeLossThresh && c.otherHealthyActivePathLocked(p.id) {
			p.degraded = true
			p.degradedByLoss = true
			p.lastProbeAt = now
		}
		return
	}
	if p.degradedByLoss && p.lossInit && lr < pathRecoverLossThresh {
		p.degraded = false
		p.degradedByLoss = false
	}
}

func (c *Conn) pathStatsLocked() []PathStats {
	out := make([]PathStats, 0, MaxPaths)
	for i := 0; i < MaxPaths; i++ {
		p := c.paths[i]
		if p == nil {
			continue
		}
		var btlBw, srttMs, minRTTMs float64
		if p.cc != nil {
			btlBw = p.cc.BtlBwMbps()
			srttMs = float64(p.cc.srtt.Microseconds()) / 1000.0
			minRTTMs = float64(p.cc.minRTT.Microseconds()) / 1000.0
		}
		out = append(out, PathStats{
			PathID:    p.id,
			Family:    p.family,
			SRTTMs:    srttMs,
			MinRTTMs:  minRTTMs,
			LossRate:  p.effectiveLossRate(),
			BtlBwMbps: btlBw,
			TxPackets: p.txPackets,
			Active:    p.active,
			Degraded:  p.degraded,
		})
	}
	return out
}

func (c *Conn) notifyPathLossRate(p *pathState, lossRate float64) {
	if p == nil || p.pktConn == nil || !p.remoteAP.IsValid() {
		return
	}
	if lo, ok := p.pktConn.(LossObserverPacketConn); ok {
		lo.SetFlowLossRate(p.remoteAP, lossRate)
	}
}
