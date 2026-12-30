package irproto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	mrand "math/rand"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"paqet/internal/irconfig"
)

// simPacketConn simulates a bidirectional lossy, delayed, rate-limited net.PacketConn pair.
type simPktItem struct {
	deliverAt time.Time
	data      []byte
	from      net.Addr
}

type simPacketConn struct {
	local       *net.UDPAddr
	peer        *simPacketConn
	oneWay      time.Duration
	rateBps     float64
	maxQueue    int
	lossRate    float64
	rngMu       sync.Mutex
	rng         *mrand.Rand
	nextFreeAt  time.Time

	txPackets   atomic.Uint64
	txBytes     atomic.Uint64
	lossDrops   atomic.Uint64
	tailDrops   atomic.Uint64
	rxCh        chan simPktItem
	pipeCh    chan simPktItem
	dlMu      sync.Mutex
	readDL    time.Time
	dlCh      chan struct{}
	closeCh   chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newSimPacketPair(rtt time.Duration, rateMbps float64, maxQueue int, lossRate float64) (*simPacketConn, *simPacketConn) {
	a := &simPacketConn{
		local:    &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 50001},
		oneWay:   rtt / 2,
		rateBps:  (rateMbps * 1_000_000.0) / 8.0,
		maxQueue: maxQueue,
		lossRate: lossRate,
		rng:      mrand.New(mrand.NewSource(42)),
		rxCh:     make(chan simPktItem, 8192),
		pipeCh:   make(chan simPktItem, 16384),
		dlCh:     make(chan struct{}),
		closeCh:  make(chan struct{}),
	}
	b := &simPacketConn{
		local:    &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 443},
		oneWay:   rtt / 2,
		rateBps:  (rateMbps * 1_000_000.0) / 8.0,
		maxQueue: maxQueue,
		lossRate: lossRate,
		rng:      mrand.New(mrand.NewSource(99)),
		rxCh:     make(chan simPktItem, 8192),
		pipeCh:   make(chan simPktItem, 16384),
		dlCh:     make(chan struct{}),
		closeCh:  make(chan struct{}),
	}
	a.peer = b
	b.peer = a
	a.wg.Add(1)
	go a.deliverLoop()
	b.wg.Add(1)
	go b.deliverLoop()
	return a, b
}

func (s *simPacketConn) deliverLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.closeCh:
			return
		case item := <-s.pipeCh:
			if wait := time.Until(item.deliverAt); wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-t.C:
				case <-s.closeCh:
					t.Stop()
					return
				}
			}
			if !s.peer.closed.Load() {
				select {
				case s.peer.rxCh <- item:
				default:
				}
			}
		}
	}
}

func (s *simPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		s.dlMu.Lock()
		dl := s.readDL
		dlCh := s.dlCh
		s.dlMu.Unlock()

		var timer *time.Timer
		var tc <-chan time.Time
		if !dl.IsZero() {
			w := time.Until(dl)
			if w <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(w)
			tc = timer.C
		}

		select {
		case item := <-s.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, item.data)
			return n, item.from, nil
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
		case <-s.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-tc:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (s *simPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	s.txPackets.Add(1)
	s.txBytes.Add(uint64(len(p)))

	cp := make([]byte, len(p))
	copy(cp, p)

	s.rngMu.Lock()
	if s.lossRate > 0 && s.rng.Float64() < s.lossRate {
		s.rngMu.Unlock()
		s.lossDrops.Add(1)
		return len(p), nil
	}
	now := time.Now()
	if s.rateBps > 0 {
		if s.nextFreeAt.Before(now) {
			s.nextFreeAt = now
		}
		queued := int(s.nextFreeAt.Sub(now).Seconds() * s.rateBps)
		if s.maxQueue > 0 && queued+len(p) > s.maxQueue {
			s.rngMu.Unlock()
			s.tailDrops.Add(1)
			return len(p), nil
		}
		serDur := time.Duration(float64(len(p)+90) / s.rateBps * float64(time.Second))
		departAt := s.nextFreeAt.Add(serDur)
		s.nextFreeAt = departAt
		deliverAt := departAt.Add(s.oneWay)
		select {
		case s.pipeCh <- simPktItem{deliverAt: deliverAt, data: cp, from: s.local}:
		default:
		}
	} else {
		deliverAt := now.Add(s.oneWay)
		select {
		case s.pipeCh <- simPktItem{deliverAt: deliverAt, data: cp, from: s.local}:
		default:
		}
	}
	s.rngMu.Unlock()
	return len(p), nil
}

func (s *simPacketConn) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closeCh)
	})
	s.wg.Wait()
	return nil
}

func (s *simPacketConn) LocalAddr() net.Addr { return s.local }
func (s *simPacketConn) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}
func (s *simPacketConn) SetReadDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.readDL = t
	close(s.dlCh)
	s.dlCh = make(chan struct{})
	s.dlMu.Unlock()
	return nil
}
func (s *simPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestZeroIdleChatter(t *testing.T) {
	cPC, sPC := newSimPacketPair(10*time.Millisecond, 0, 0, 0)
	defer cPC.Close()
	defer sPC.Close()

	ln, err := Listen(sPC, Config{Profile: irconfig.ProfileBalanced, PacingEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cli, err := Dial(cPC, sPC.LocalAddr(), Config{Profile: irconfig.ProfileBalanced, PacingEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	time.Sleep(150 * time.Millisecond)
	if got := cPC.txPackets.Load(); got != 0 {
		t.Fatalf("Zero-Idle-Chatter violated on idle client: sent %d packets", got)
	}
	if got := sPC.txPackets.Load(); got != 0 {
		t.Fatalf("Zero-Idle-Chatter violated on idle server: sent %d packets", got)
	}
}

func TestHalfCloseStream_TrailingBytes(t *testing.T) {
	cPC, sPC := newSimPacketPair(20*time.Millisecond, 100.0, 256*1024, 0.02)
	defer cPC.Close()
	defer sPC.Close()

	ln, err := Listen(sPC, Config{Profile: irconfig.ProfileBalanced, PacingEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cli, err := Dial(cPC, sPC.LocalAddr(), Config{Profile: irconfig.ProfileBalanced, PacingEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	req := make([]byte, 64*1024+123)
	resp := make([]byte, 192*1024+77)
	_, _ = rand.Read(req)
	_, _ = rand.Read(resp)
	wantReq := sha256.Sum256(req)
	wantResp := sha256.Sum256(resp)

	errCh := make(chan error, 1)
	go func() {
		srvConn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		st, err := srvConn.AcceptStream()
		if err != nil {
			errCh <- err
			return
		}
		defer st.Close()
		gotReq, err := io.ReadAll(st)
		if err != nil {
			errCh <- err
			return
		}
		if sha256.Sum256(gotReq) != wantReq {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := st.Write(resp); err != nil {
			errCh <- err
			return
		}
		errCh <- st.CloseWrite()
	}()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.Write(req); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	gotResp, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("read trailing resp after CloseWrite: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
	if sha256.Sum256(gotResp) != wantResp {
		t.Fatalf("trailing response SHA256 mismatch (got %dB want %dB)", len(gotResp), len(resp))
	}
}

func TestFEC_XORAndReedSolomon_ZeroRTTRecovery(t *testing.T) {
	// 1. Test XOR (K=8, M=1) recovery of a single dropped packet.
	var tx fecTXGroup
	dec := newFECDecoder()
	const k1 = 8
	var shards [][]byte
	for i := 0; i < k1; i++ {
		body := bytes.Repeat([]byte{byte(i + 1)}, 100+i*17)
		shards = append(shards, body)
		gid, idx, okK, okM := tx.BeginShard(k1, 1)
		pktNum := uint32(100 + i)
		parities := tx.CommitShard(pktNum, body)
		if i != 3 { // Drop shard 3!
			_ = dec.AddDataShard(gid, idx, okK, okM, pktNum, body)
		}
		if len(parities) > 0 {
			rec := dec.AddParityShard(parities[0])
			if len(rec) != 1 {
				t.Fatalf("XOR FEC expected 1 recovered packet, got %d", len(rec))
			}
			if rec[0].PacketNum != 103 || !bytes.Equal(rec[0].Body, shards[3]) {
				t.Fatalf("XOR FEC recovered wrong packet: num=%d len=%d", rec[0].PacketNum, len(rec[0].Body))
			}
		}
	}

	// 2. Test Reed-Solomon (K=6, M=2) recovery of TWO simultaneous dropped packets!
	var txRS fecTXGroup
	decRS := newFECDecoder()
	const k2, m2 = 6, 2
	var rsShards [][]byte
	for i := 0; i < k2; i++ {
		body := bytes.Repeat([]byte{byte(0xA0 + i)}, 200+i*13)
		rsShards = append(rsShards, body)
		gid, idx, okK, okM := txRS.BeginShard(k2, m2)
		pktNum := uint32(200 + i)
		parities := txRS.CommitShard(pktNum, body)
		if i != 1 && i != 4 { // Drop BOTH shards 1 and 4!
			_ = decRS.AddDataShard(gid, idx, okK, okM, pktNum, body)
		}
		if len(parities) > 0 {
			var allRec []recoveredPacket
			for _, pf := range parities {
				allRec = append(allRec, decRS.AddParityShard(pf)...)
			}
			if len(allRec) != 2 {
				t.Fatalf("RS(6,2) expected 2 recovered packets, got %d", len(allRec))
			}
			byNum := map[uint32][]byte{}
			for _, r := range allRec {
				byNum[r.PacketNum] = r.Body
			}
			if !bytes.Equal(byNum[201], rsShards[1]) || !bytes.Equal(byNum[204], rsShards[4]) {
				t.Fatal("RS(6,2) recovered payload mismatch")
			}
		}
	}
}

func TestAdaptiveFEC_PolicyBands(t *testing.T) {
	fc := newFECController(irconfig.ProfileBalanced, false)
	if fc.Enabled() {
		t.Fatal("balanced should start with FEC off")
	}
	// Feed 0.2% loss -> stays OFF.
	for i := 0; i < 10; i++ {
		fc.ObserveLoss(0.002)
	}
	if fc.Enabled() {
		t.Fatalf("expected FEC off at 0.2%% loss, got ratio=%.2f", fc.Ratio())
	}

	// Feed 5% loss -> Light XOR FEC (10:1).
	for i := 0; i < 10; i++ {
		fc.ObserveLoss(0.05)
	}
	k, m := fc.Params()
	if k != 10 || m != 1 {
		t.Fatalf("expected Light XOR FEC (10,1) at 5%% loss, got (%d,%d)", k, m)
	}

	// Feed 15% loss -> Strong RS FEC (6:2).
	for i := 0; i < 15; i++ {
		fc.ObserveLoss(0.15)
	}
	k, m = fc.Params()
	if k != 6 || m != 2 {
		t.Fatalf("expected Strong RS FEC (6,2) at 15%% loss, got (%d,%d)", k, m)
	}

	// Rescue profile starts directly in Strong RS FEC (6:2).
	fcRescue := newFECController(irconfig.ProfileRescue, false)
	rk, rm := fcRescue.Params()
	if rk != 6 || rm != 2 {
		t.Fatalf("rescue profile expected (6,2), got (%d,%d)", rk, rm)
	}
}

func TestSACK_LossRecoveryAndDynamicMTU(t *testing.T) {
	// 5% random loss + 90ms RTT + 100 Mbps bottleneck + 128 KiB FIFO queue.
	cPC, sPC := newSimPacketPair(90*time.Millisecond, 100.0, 128*1024, 0.05)
	defer cPC.Close()
	defer sPC.Close()

	cfg := Config{
		Profile:       irconfig.ProfileBalanced,
		MaxPacketSize: 1320,
		PacingEnabled: true,
		MaxRateMbps:   95.0,
	}
	ln, err := Listen(sPC, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cli, err := Dial(cPC, sPC.LocalAddr(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	const totalBytes = 8 * 1024 * 1024
	payload := bytes.Repeat([]byte{0x5A, 0xA5, 0x3C, 0xC3}, totalBytes/4)
	wantHash := sha256.Sum256(payload)

	doneSrv := make(chan error, 1)
	go func() {
		srvConn, err := ln.Accept()
		if err != nil {
			doneSrv <- err
			return
		}
		st, err := srvConn.AcceptStream()
		if err != nil {
			doneSrv <- err
			return
		}
		defer st.Close()
		h := sha256.New()
		if _, err := io.Copy(h, st); err != nil {
			doneSrv <- err
			return
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		if sum != wantHash {
			doneSrv <- io.ErrUnexpectedEOF
			return
		}
		_, err = st.Write([]byte("OK"))
		_ = st.CloseWrite()
		doneSrv <- err
	}()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	start := time.Now()
	// Exercise dynamic PLPMTUD MTU step-up and step-down mid-transfer!
	written := 0
	for written < len(payload) {
		end := written + 32*1024
		if end > len(payload) {
			end = len(payload)
		}
		if written == 512*1024 {
			cli.SetMaxPacketSize(1396)
		} else if written == 1536*1024 {
			cli.SetMaxPacketSize(1240)
		} else if written == 2560*1024 {
			cli.SetMaxPacketSize(1396)
		}
		if _, err := st.Write(payload[written:end]); err != nil {
			t.Fatalf("stream write: %v", err)
		}
		written = end
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	writeDoneDur := time.Since(start)
	var ack [2]byte
	if _, err := io.ReadFull(st, ack[:]); err != nil {
		t.Fatalf("read server OK: %v", err)
	}
	dur := time.Since(start)
	if err := <-doneSrv; err != nil {
		t.Fatalf("server error: %v", err)
	}

	goodputMbps := (float64(totalBytes) * 8.0) / (dur.Seconds() * 1_000_000.0)
	wireRatio := float64(cPC.txBytes.Load()) / float64(totalBytes)
	stats := cli.Stats()
	t.Logf("irproto 90ms/5%% loss/100Mbps: Goodput=%.2f Mbps (writeDone=%s total=%s) | WireRatio=%.3fx | BtlBw=%.2f Mbps | SRTT=%.1fms | Loss=%.2f%% | FEC=%.2f | Retrans=%.2f%% (txPkts=%d rePkts=%d lossDrops=%d tailDrops=%d)",
		goodputMbps, writeDoneDur.Round(time.Millisecond), dur.Round(time.Millisecond), wireRatio, stats.BtlBwMbps, stats.SRTTMs, stats.LossRate*100, stats.FECRatio, stats.RetransmitRate*100,
		stats.TxPackets, stats.RetransmitPackets, cPC.lossDrops.Load(), cPC.tailDrops.Load())

	if goodputMbps < testMinSingleSessionGoodputMbps {
		t.Fatalf("irproto single-session goodput %.2f Mbps below %.1f Mbps target", goodputMbps, testMinSingleSessionGoodputMbps)
	}
	if wireRatio > 1.25 {
		t.Fatalf("irproto wire overhead ratio %.3fx exceeded 1.25x", wireRatio)
	}
}

func TestQoS_InteractivePriorityUnderBulkLoad(t *testing.T) {
	cPC, sPC := newSimPacketPair(60*time.Millisecond, 60.0, 128*1024, 0.02)
	defer cPC.Close()
	defer sPC.Close()

	cfg := Config{
		Profile:       irconfig.ProfileBalanced,
		MaxPacketSize: 1320,
		PacingEnabled: true,
		MaxRateMbps:   58.0,
	}
	ln, err := Listen(sPC, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cli, err := Dial(cPC, sPC.LocalAddr(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Server handles both bulk sink (first byte 0x01) and interactive echo (first byte 0x02).
	go func() {
		srvConn, err := ln.Accept()
		if err != nil {
			return
		}
		for {
			st, err := srvConn.AcceptStream()
			if err != nil {
				return
			}
			go func(s *Stream) {
				defer s.Close()
				var kind [1]byte
				if _, err := io.ReadFull(s, kind[:]); err != nil {
					return
				}
				if kind[0] == 0x01 {
					_, _ = io.Copy(io.Discard, s)
					_, _ = s.Write([]byte{1})
					_ = s.CloseWrite()
					return
				}
				buf := make([]byte, 64)
				for {
					if _, err := io.ReadFull(s, buf); err != nil {
						return
					}
					if _, err := s.Write(buf); err != nil {
						return
					}
				}
			}(st)
		}
	}()

	// Start saturating bulk stream in background.
	bulkSt, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	bulkDone := make(chan struct{})
	go func() {
		defer close(bulkDone)
		defer bulkSt.Close()
		_, _ = bulkSt.Write([]byte{0x01})
		chunk := bytes.Repeat([]byte{0x77}, 32*1024)
		for i := 0; i < 120; i++ { // ~3.8 MiB bulk load
			if _, err := bulkSt.Write(chunk); err != nil {
				return
			}
		}
		_ = bulkSt.CloseWrite()
		var ok [1]byte
		_, _ = io.ReadFull(bulkSt, ok[:])
	}()

	// Give bulk transfer 80ms to fully saturate the link, then run 15 interactive 64B pings.
	time.Sleep(80 * time.Millisecond)

	pingSt, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer pingSt.Close()
	if _, err := pingSt.Write([]byte{0x02}); err != nil {
		t.Fatal(err)
	}

	var pingRTTs []float64
	req := make([]byte, 64)
	resp := make([]byte, 64)
	for i := 0; i < 15; i++ {
		binary.BigEndian.PutUint64(req[:8], uint64(i+1))
		t0 := time.Now()
		if _, err := pingSt.Write(req); err != nil {
			t.Fatalf("ping write %d: %v", i, err)
		}
		if _, err := io.ReadFull(pingSt, resp); err != nil {
			t.Fatalf("ping read %d: %v", i, err)
		}
		pingRTTs = append(pingRTTs, float64(time.Since(t0).Microseconds())/1000.0)
	}
	<-bulkDone

	sort.Float64s(pingRTTs)
	p50 := pingRTTs[len(pingRTTs)/2]
	p99 := pingRTTs[len(pingRTTs)-1]
	t.Logf("Interactive 64B TCP ping under saturated 60Mbps bulk load (base RTT=60ms, 2%% loss): p50=%.1fms p99=%.1fms", p50, p99)
	if p50 > 120.0 {
		t.Fatalf("interactive ping p50 %.1fms suffered severe bufferbloat (expected <= 120ms on 60ms base RTT)", p50)
	}
}

func TestOOOChunks_HighBDPCoalescingAndExactReassembly(t *testing.T) {
	cPC, sPC := newSimPacketPair(10*time.Millisecond, 0, 0, 0)
	defer cPC.Close()
	defer sPC.Close()

	const (
		chunkSize  = 1100
		numPackets = 8200 // > 8,000 packets and > 8 MiB (9.02 MiB)
		totalBytes = chunkSize * numPackets
	)

	// Construct server-side Conn directly without background rxLoop so packet injection is 100% deterministic.
	srv := newConn(sPC, cPC.LocalAddr(), true, false, Config{
		Profile:       irconfig.ProfileBalanced,
		StreamRecvWin: 16 * 1024 * 1024,
		ConnRecvWin:   32 * 1024 * 1024,
	}, nil)
	defer srv.Close()

	payload := make([]byte, totalBytes)
	for i := range payload {
		payload[i] = byte((i*31 + i/257) & 0xFF)
	}
	wantHash := sha256.Sum256(payload)

	makePkt := func(pktNum uint32, idx int, fin bool) []byte {
		off := uint64(idx * chunkSize)
		data := payload[off : off+chunkSize]
		raw := encodePacketHeader(make([]byte, 0, basePktHeaderLen+chunkSize+16), packetHeader{
			AckEliciting: true,
			PacketNum:    pktNum,
		})
		return appendStreamDataFrame(raw, streamDataFrame{
			StreamID: 1,
			Offset:   off,
			FIN:      fin,
			Data:     data,
		}, false)
	}

	// Drop packet #1 (idx=0); deliver packets #2..#8200 (8,199 consecutive OOO packets, >8 MiB) behind the hole!
	for i := 1; i < numPackets; i++ {
		srv.handlePacket(makePkt(uint32(i+1), i, i == numPackets-1))
	}

	srv.mu.Lock()
	st := srv.streams[1]
	rxLargest := srv.rxLargestPkt
	srv.mu.Unlock()
	if st == nil {
		t.Fatal("expected stream 1 to be accepted")
	}

	st.mu.Lock()
	oooCount := len(st.oooChunks)
	oooBytes := st.oooBytes
	st.mu.Unlock()

	if oooCount > 2 {
		t.Fatalf("expected OOO intervals to coalesce to <= 2, got %d", oooCount)
	}
	wantOOOBytes := uint64(totalBytes - chunkSize)
	if oooBytes != wantOOOBytes {
		t.Fatalf("expected zero dropped OOO bytes: got %d, want %d", oooBytes, wantOOOBytes)
	}
	if rxLargest != numPackets {
		t.Fatalf("expected rxLargestPkt=%d, got %d", numPackets, rxLargest)
	}

	// Now deliver the missing packet #1 (idx=0) and assert 100% byte-exact SHA-256 reassembly with zero deadlock.
	readDone := make(chan struct{})
	var got []byte
	var readErr error
	go func() {
		defer close(readDone)
		_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, readErr = io.ReadAll(st)
	}()

	// Deliver retransmitted chunk #1 (offset 0) with a fresh monotonic PacketNum (matching irproto SACK/PTO retransmit semantics).
	srv.handlePacket(makePkt(uint32(numPackets+1), 0, false))

	select {
	case <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("stream deadlocked after delivering missing packet #1")
	}
	if readErr != nil {
		t.Fatalf("ReadAll failed: %v", readErr)
	}
	if len(got) != totalBytes {
		t.Fatalf("reassembled length mismatch: got %d, want %d", len(got), totalBytes)
	}
	if sha256.Sum256(got) != wantHash {
		t.Fatal("reassembled payload SHA-256 mismatch")
	}

	st.mu.Lock()
	remChunks := len(st.oooChunks)
	remBytes := st.oooBytes
	st.mu.Unlock()
	if remChunks != 0 || remBytes != 0 {
		t.Fatalf("expected drained OOO state (0, 0), got chunks=%d bytes=%d", remChunks, remBytes)
	}
}

func TestDropBeforeACK_OverWindowFrameNotAcked(t *testing.T) {
	cPC, sPC := newSimPacketPair(10*time.Millisecond, 0, 0, 0)
	defer cPC.Close()
	defer sPC.Close()

	srv := newConn(sPC, cPC.LocalAddr(), true, false, Config{
		Profile:       irconfig.ProfileBalanced,
		StreamRecvWin: 32 * 1024, // Small 32 KiB advertised receive window
		ConnRecvWin:   64 * 1024,
	}, nil)
	defer srv.Close()

	buildStreamPkt := func(pktNum uint32, offset uint64, dataLen int) []byte {
		raw := encodePacketHeader(make([]byte, 0, basePktHeaderLen+dataLen+16), packetHeader{
			AckEliciting: true,
			PacketNum:    pktNum,
		})
		return appendStreamDataFrame(raw, streamDataFrame{
			StreamID: 1,
			Offset:   offset,
			Data:     bytes.Repeat([]byte{0xAB}, dataLen),
		}, false)
	}

	// 1. In-window packet #1 -> accepted and recorded in ACK set.
	srv.handlePacket(buildStreamPkt(1, 0, 1024))
	srv.mu.Lock()
	af1 := srv.buildAckFrameLocked(time.Now())
	srv.mu.Unlock()
	if !ackFrameContains(af1, 1) {
		t.Fatalf("expected in-window pkt 1 to be ACKed, got ack=%+v", af1)
	}

	// 2. Over-window packet #2 (offset 64 KiB > 32 KiB StreamRecvWin) -> MUST be rejected AND NOT ACKed!
	srv.handlePacket(buildStreamPkt(2, 64*1024, 1024))
	srv.mu.Lock()
	af2 := srv.buildAckFrameLocked(time.Now())
	st := srv.streams[1]
	srv.mu.Unlock()
	if ackFrameContains(af2, 2) {
		t.Fatalf("Drop-Before-ACK violated: rejected over-window pkt 2 was recorded in ACK frame %+v", af2)
	}
	if af2.LargestAcked != 1 {
		t.Fatalf("expected LargestAcked to remain 1 after rejecting pkt 2, got %d", af2.LargestAcked)
	}
	st.mu.Lock()
	if len(st.oooChunks) != 0 || st.oooBytes != 0 {
		t.Fatalf("over-window chunk unexpectedly buffered: chunks=%d bytes=%d", len(st.oooChunks), st.oooBytes)
	}
	st.mu.Unlock()

	// 3. Subsequent in-window packet #3 -> accepted & ACKed, while pkt 2 MUST remain un-ACKed (SACK hole!).
	srv.handlePacket(buildStreamPkt(3, 1024, 1024))
	srv.mu.Lock()
	af3 := srv.buildAckFrameLocked(time.Now())
	srv.mu.Unlock()
	if !ackFrameContains(af3, 3) || !ackFrameContains(af3, 1) {
		t.Fatalf("expected pkts 1 and 3 to be ACKed, got %+v", af3)
	}
	if ackFrameContains(af3, 2) {
		t.Fatalf("Drop-Before-ACK violated: rejected pkt 2 appeared in SACK bitmap %+v", af3)
	}
}

func TestBBR_FlowControlStallDoesNotPoisonBtlBw(t *testing.T) {
	// Part A: Unit-test bbrController directly across saturated 160 Mbps -> flow-control stall at 2 Mbps.
	cc := newBBRController(Config{
		Profile:       irconfig.ProfileBalanced,
		PacingEnabled: true,
		MaxRateMbps:   500.0,
	})

	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	now := t0
	cc.OnRTTSample(now, 80*time.Millisecond, 0)

	// Feed 6 saturated RTT rounds at 160 Mbps (20 MB/s = 1,600,000 bytes per 80ms RTT).
	const bytesPerRound160 = 1_600_000
	for round := 0; round < 6; round++ {
		sentAt := now
		delivAtSend, delivTimeAtSend, firstSent := cc.OnPacketSent(sentAt, bytesPerRound160)
		now = now.Add(80 * time.Millisecond)
		cc.OnAck(now, bytesPerRound160, sentAt, firstSent, delivAtSend, delivTimeAtSend, false, bytesPerRound160, 0.0, 0.0, 1200)
	}
	beforeMbps := cc.BtlBwMbps()
	if beforeMbps < 150.0 {
		t.Fatalf("expected saturated BtlBw >= 150 Mbps before stall, got %.2f Mbps", beforeMbps)
	}

	// Simulate 15 flow-control-blocked / app-limited stall intervals (e.g. 2 Mbps trickle across 500ms stalls).
	// Even across > bbrBwWindowRounds (10) rounds, BtlBw must NOT be poisoned downward!
	const stallBytes = 125_000 // 125 KB / 0.5s = 2 Mbps
	for i := 0; i < 15; i++ {
		sentAt := now
		delivAtSend, delivTimeAtSend, firstSent := cc.OnPacketSent(sentAt, stallBytes)
		// Mark flow-control/app-limited right after send (just like Conn when MaxStreamData exhausts!).
		cc.MarkAppLimited(stallBytes)
		now = now.Add(500 * time.Millisecond)
		// Notice isAppLimited=false on the packet itself, testing MarkAppLimited watermark protection!
		cc.OnAck(now, stallBytes, sentAt, firstSent, delivAtSend, delivTimeAtSend, false, 0, 0.0, 0.0, 1200)
	}
	afterMbps := cc.BtlBwMbps()
	if afterMbps < 150.0 {
		t.Fatalf("flow-control stall poisoned BtlBw: before=%.2f Mbps, after=%.2f Mbps (expected >= 150 Mbps)", beforeMbps, afterMbps)
	}

	// Part B: Verify Conn detects peer flow-control exhaustion (MaxStreamData & MaxData) as app-limited.
	cPC, sPC := newSimPacketPair(10*time.Millisecond, 0, 0, 0)
	defer cPC.Close()
	defer sPC.Close()

	cli := newConn(cPC, sPC.LocalAddr(), false, false, Config{
		Profile:       irconfig.ProfileBalanced,
		PacingEnabled: true,
	}, nil)
	defer cli.Close()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.sendRing.Write(bytes.Repeat([]byte{0x42}, 64*1024))
	st.sendBaseOff = 4096
	st.sendLimit = 64 * 1024 // Still has sendable window
	st.mu.Unlock()

	cli.mu.Lock()
	if cli.isAppOrFlowControlLimitedLocked() {
		cli.mu.Unlock()
		t.Fatal("expected NOT app/flow-control-limited while stream has sendable bytes inside sendLimit")
	}
	// Exhaust peer MaxStreamData: sendBaseOff == sendLimit while sendRing still has bytes.
	st.mu.Lock()
	st.sendLimit = st.sendBaseOff
	st.mu.Unlock()
	if !cli.isAppOrFlowControlLimitedLocked() {
		cli.mu.Unlock()
		t.Fatal("expected app/flow-control-limited when MaxStreamData is exhausted")
	}
	// Record a sent packet while flow-control blocked -> must be flagged isAppLimited & MarkAppLimited.
	cli.paths[0].bytesInFlight = cli.paths[0].cc.cwndBytes // Full CWND so only FC-limited check triggers!
	cli.recordSentPacketLocked(1, cli.paths[0], nil, now, 1200, true, false, 0, 0, nil)
	sp := cli.sentByNum[1]
	markedAppLim := cli.paths[0].cc.IsAppLimited()
	cli.mu.Unlock()

	if sp == nil || !sp.isAppLimited {
		t.Fatalf("expected sentPacket.isAppLimited=true when flow-control blocked, got %+v", sp)
	}
	if !markedAppLim {
		t.Fatal("expected bbrController.IsAppLimited()==true after flow-control-blocked send")
	}
}

func TestBlackholePTOAutoClose_PreservesZeroIdleChatter(t *testing.T) {
	// Part 1: Idle connection must NEVER auto-close and must emit strictly 0 packets.
	idleC, idleS := newSimPacketPair(10*time.Millisecond, 0, 0, 0)
	defer idleC.Close()
	defer idleS.Close()

	idleConn, err := Dial(idleC, idleS.LocalAddr(), Config{
		Profile:       irconfig.ProfileBalanced,
		PacingEnabled: true,
	})
	if err != nil {
		t.Fatalf("Dial idle: %v", err)
	}
	defer idleConn.Close()

	time.Sleep(120 * time.Millisecond)
	if idleConn.IsClosed() {
		t.Fatal("idle Conn unexpectedly auto-closed")
	}
	if got := idleC.txPackets.Load(); got != 0 {
		t.Fatalf("Zero-Idle-Chatter violated on idle Conn: sent %d packets", got)
	}

	// Part 2: Blackholed connection with active in-flight ACK-eliciting data must
	// auto-close cleanly after consecutive PTOs (>= 5 PTOs & >= 5s with no peer RX).
	cPC, sPC := newSimPacketPair(10*time.Millisecond, 0, 0, 1.0) // 100% blackhole
	defer cPC.Close()
	defer sPC.Close()

	// Use a controllable virtual clock to trigger PTO backoff deterministically and fast.
	var clkMu sync.Mutex
	curTime := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		curTime = curTime.Add(d)
		clkMu.Unlock()
	}

	cli, err := Dial(cPC, sPC.LocalAddr(), Config{
		Profile:       irconfig.ProfileBalanced,
		PacingEnabled: true,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("Dial blackhole: %v", err)
	}
	defer cli.Close()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := st.Write([]byte("ping-into-blackhole")); err != nil {
		t.Fatalf("stream Write: %v", err)
	}

	// Wait for initial packet to be sent and tracked in flight.
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if cPC.txPackets.Load() >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cPC.txPackets.Load() == 0 {
		t.Fatal("expected initial packet to be transmitted")
	}

	// Step virtual time across 6 PTO intervals (> 5s total) and wake txLoop each step.
	for i := 0; i < 8 && !cli.IsClosed(); i++ {
		advance(2100 * time.Millisecond)
		cli.wakeTX()
		time.Sleep(15 * time.Millisecond)
	}

	closeDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(closeDeadline) && !cli.IsClosed() {
		time.Sleep(10 * time.Millisecond)
	}
	if !cli.IsClosed() {
		t.Fatal("expected blackholed Conn with in-flight data to auto-close after consecutive PTOs")
	}

	// Stream Read must unblock with an error rather than hanging.
	var buf [16]byte
	if _, err := st.Read(buf[:]); err == nil {
		t.Fatal("expected stream Read to return error after Conn auto-close")
	}
}

func TestConnFlowControl_NoDeadlockOnClosedAndLateStreams(t *testing.T) {
	// Small connection receive window so >4x ConnRecvWin of aborted/unread/late bytes
	// would immediately deadlock connSendLimit if any unread or late byte leaked.
	const (
		connWin   = 256 * 1024 // 256 KiB
		streamWin = 128 * 1024 // 128 KiB
		numAborts = 16
		chunkSize = 64 * 1024 // 16 * 64 KiB = 1 MiB (4x ConnRecvWin)
	)

	cPC, sPC := newSimPacketPair(20*time.Millisecond, 0, 0, 0.0)
	defer cPC.Close()
	defer sPC.Close()

	cfg := Config{
		Profile:       irconfig.ProfileBalanced,
		PacingEnabled: true,
		StreamRecvWin: streamWin,
		ConnRecvWin:   connWin,
	}

	ln, err := Listen(sPC, cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	cli, err := Dial(cPC, sPC.LocalAddr(), cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cli.Close()

	payload := make([]byte, chunkSize)
	for i := range payload {
		payload[i] = byte(i)
	}

	// Server accepts streams:
	// - First numAborts streams: blast 64 KiB immediately (client aborts mid-stream / unread / CloseRead).
	// - Final verification stream: echo back 512 KiB (>2x ConnRecvWin) to prove zero deadlock.
	srvDone := make(chan error, 1)
	clientDone := make(chan struct{})
	defer close(clientDone)
	go func() {
		srvConn, err := ln.Accept()
		if err != nil {
			srvDone <- err
			return
		}
		defer srvConn.Close()

		for i := 0; i < numAborts; i++ {
			st, err := srvConn.AcceptStream()
			if err != nil {
				srvDone <- err
				return
			}
			// Read 1-byte trigger, then blast 64 KiB in background while client aborts.
			var trig [1]byte
			_, _ = io.ReadFull(st, trig[:])
			go func(s *Stream) {
				defer s.Close()
				_, _ = s.Write(payload)
				_ = s.CloseWrite()
			}(st)
		}

		// Final healthy stream after all aborted/unread/late traffic.
		verifySt, err := srvConn.AcceptStream()
		if err != nil {
			srvDone <- err
			return
		}
		defer verifySt.Close()
		var trig [1]byte
		if _, err := io.ReadFull(verifySt, trig[:]); err != nil {
			srvDone <- err
			return
		}
		for i := 0; i < 8; i++ { // 8 * 64 KiB = 512 KiB (> 2x ConnRecvWin)
			if _, err := verifySt.Write(payload); err != nil {
				srvDone <- err
				return
			}
		}
		if err := verifySt.CloseWrite(); err != nil {
			srvDone <- err
			return
		}
		srvDone <- nil
		<-clientDone
	}()

	// Trigger numAborts aborted streams mixing unread Close(), partial-read Close(), and CloseRead().
	for i := 0; i < numAborts; i++ {
		st, err := cli.OpenStream()
		if err != nil {
			t.Fatalf("OpenStream[%d]: %v", i, err)
		}
		if _, err := st.Write([]byte{'G'}); err != nil {
			t.Fatalf("Write trigger[%d]: %v", i, err)
		}
		_ = st.CloseWrite()

		switch i % 3 {
		case 0:
			// Read 1 KiB then immediately Close(), leaving remaining buffered + in-flight late bytes.
			var partial [1024]byte
			_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(st, partial[:]); err != nil {
				t.Fatalf("partial Read[%d]: %v", i, err)
			}
			_ = st.Close()
		case 1:
			// CloseRead() without reading any bytes once data starts arriving, then Close().
			time.Sleep(15 * time.Millisecond)
			_ = st.CloseRead()
			_ = st.Close()
		default:
			// Wait briefly for server frames to buffer unread in readRing/oooChunks, then Close().
			time.Sleep(25 * time.Millisecond)
			_ = st.Close()
		}
	}

	// Verify subsequent stream transfers >2x ConnRecvWin cleanly without deadlocking.
	verifySt, err := cli.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream verify: %v", err)
	}
	defer verifySt.Close()
	if _, err := verifySt.Write([]byte{'V'}); err != nil {
		t.Fatalf("Write verify trigger: %v", err)
	}
	_ = verifySt.CloseWrite()
	_ = verifySt.SetReadDeadline(time.Now().Add(5 * time.Second))

	got, err := io.ReadAll(verifySt)
	if err != nil {
		t.Fatalf("subsequent stream deadlocked or failed after aborted/late streams: %v (read %d bytes)", err, len(got))
	}
	wantBytes := 8 * chunkSize
	if len(got) != wantBytes {
		t.Fatalf("verify stream byte count mismatch: got %d, want %d", len(got), wantBytes)
	}

	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("server error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server goroutine")
	}

	// Also verify Path 0 initial pacing rate is not capped to defaultMultipathInitRateMbps when active_paths == 1.
	mpC, mpS := newSimPacketPair(10*time.Millisecond, 0, 0, 0)
	defer mpC.Close()
	defer mpS.Close()
	mpConn := newConn(mpC, mpS.LocalAddr(), false, false, Config{
		Profile:       irconfig.ProfileBalanced,
		PacingEnabled: true,
		MultipathMode: irconfig.MultipathModeAuto,
	}, nil)
	if gotMbps := bpsToMbps(mpConn.cc.pacingRate); gotMbps < defaultInitRateMbps-0.1 {
		t.Fatalf("Path 0 initial pacing rate capped while active_paths==1: got %.1f Mbps, want %.1f Mbps", gotMbps, defaultInitRateMbps)
	}
}
