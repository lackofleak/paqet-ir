package status

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 10 * time.Second
	defaultWriteTimeout      = 10 * time.Second
	defaultIdleTimeout       = 30 * time.Second
	defaultMaxHeaderBytes    = 64 << 10
)

var (
	loopbackIPv4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	loopbackIPv6 = netip.AddrFrom16([16]byte{15: 1})

	// ErrServerAlreadyStarted is returned when Start is called more than once.
	ErrServerAlreadyStarted = errors.New("status server already started")
	// ErrServerClosed is returned when Start is called after Shutdown.
	ErrServerClosed = errors.New("status server already closed")
)

// SnapshotProvider supplies point-in-time operational telemetry for the status server.
type SnapshotProvider interface {
	Snapshot() Snapshot
}

// SnapshotFunc adapts a function to SnapshotProvider.
type SnapshotFunc func() Snapshot

// Snapshot invokes f and returns its Snapshot.
func (f SnapshotFunc) Snapshot() Snapshot {
	if f == nil {
		return Snapshot{}
	}
	return f()
}

// Snapshot is the JSON schema returned by GET /status.
type Snapshot struct {
	Instance          string            `json:"instance"`
	Role              string            `json:"role"`
	Engine               string            `json:"engine,omitempty"`
	Profile              string            `json:"profile"`
	ActiveStealthMode    string            `json:"active_stealth_mode"`
	ActiveDesyncStrategy string            `json:"active_desync_strategy,omitempty"`
	FirewallBackend      string            `json:"firewall_backend,omitempty"`
	Cipher               string            `json:"cipher,omitempty"`
	MTU                  int               `json:"mtu,omitempty"`
	ActiveFamily         string            `json:"active_family"`
	FailoverState     string            `json:"failover_state"`
	LinkSnapshot      *LinkSnapshotView `json:"link_snapshot,omitempty"`
	IdleSleeping      bool              `json:"idle_sleeping"`
	RSTCanaryOK       bool              `json:"rst_canary_ok"`
	RSTLeaks          uint64            `json:"rst_leaks"`
	TotalRotations    uint64            `json:"total_rotations"`
	ActiveStreams     int64             `json:"active_streams"`
	TxWireBytes       uint64            `json:"tx_wire_bytes"`
	TxPayloadBytes    uint64            `json:"tx_payload_bytes"`
	WireOverheadRatio float64           `json:"wire_overhead_ratio"`
	PacedPackets      uint64            `json:"paced_packets"`
	UDPBypassPackets  uint64            `json:"udp_bypass_packets"`
	BtlBwMbps         float64           `json:"btl_bw_mbps,omitempty"`
	SRTTMs            float64           `json:"srtt_ms,omitempty"`
	LossRate          float64           `json:"loss_rate,omitempty"`
	FECRatio          float64           `json:"fec_ratio,omitempty"`
	RetransmitRate    float64           `json:"retransmit_rate,omitempty"`
	ActivePaths       int               `json:"active_paths,omitempty"`
	PathStats         []PathStatus      `json:"path_stats,omitempty"`
	Degraded          bool              `json:"degraded,omitempty"`
	DegradedReason    string            `json:"degraded_reason,omitempty"`
	Sessions          []SessionStatus   `json:"sessions"`
}

// PathStatus is the JSON view of a single Active-Active Multi-Path subflow.
type PathStatus struct {
	SessionID string  `json:"session_id,omitempty"`
	PathID    uint8   `json:"path_id"`
	Family    string  `json:"family"`
	SRTTMs    float64 `json:"srtt_ms"`
	LossRate  float64 `json:"loss_rate"`
	BtlBwMbps float64 `json:"btl_bw_mbps"`
	TxPackets uint64  `json:"tx_packets"`
	Degraded  bool    `json:"degraded"`
}

// LinkSnapshotView is the JSON view of resolved L2/L3 network discovery state.
type LinkSnapshotView struct {
	InterfaceName string          `json:"interface_name"`
	LocalMAC      string          `json:"local_mac,omitempty"`
	IPv4          *FamilyLinkView `json:"ipv4,omitempty"`
	IPv6          *FamilyLinkView `json:"ipv6,omitempty"`
}

// FamilyLinkView is the JSON view of a single address family's resolved network tuple.
type FamilyLinkView struct {
	InterfaceName string `json:"interface_name,omitempty"`
	LocalIP       string `json:"local_ip"`
	GatewayIP     string `json:"gateway_ip"`
	GatewayMAC    string `json:"gateway_mac,omitempty"`
}

// SessionStatus is the JSON view of a single pooled transport session.
type SessionStatus struct {
	ID             string  `json:"id"`
	Engine         string  `json:"engine,omitempty"`
	Family         string  `json:"family"`
	StealthMode    string  `json:"stealth_mode,omitempty"`
	LocalAddr      string  `json:"local_addr"`
	RemoteAddr     string  `json:"remote_addr"`
	AgeSec         float64 `json:"age_sec"`
	Draining       bool    `json:"draining"`
	ActiveStreams  int     `json:"active_streams"`
	BytesTx        uint64  `json:"bytes_tx"`
	BytesRx        uint64  `json:"bytes_rx"`
	RTTMs          int64   `json:"rtt_ms"`
	BtlBwMbps      float64 `json:"btl_bw_mbps,omitempty"`
	SRTTMs         float64 `json:"srtt_ms,omitempty"`
	LossRate       float64 `json:"loss_rate,omitempty"`
	FECRatio       float64      `json:"fec_ratio,omitempty"`
	RetransmitRate float64      `json:"retransmit_rate,omitempty"`
	ActivePaths    int          `json:"active_paths,omitempty"`
	PathStats      []PathStatus `json:"path_stats,omitempty"`
}

// HealthResponse is the JSON schema returned by GET /healthz.
type HealthResponse struct {
	OK          bool   `json:"ok"`
	RSTCanaryOK bool   `json:"rst_canary_ok"`
	Degraded    bool   `json:"degraded,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type unhealthyHealthResponse struct {
	OK          bool   `json:"ok"`
	RSTCanaryOK bool   `json:"rst_canary_ok"`
	Degraded    bool   `json:"degraded"`
	Reason      string `json:"reason,omitempty"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// ValidateLoopbackListen strictly verifies that listenAddr is a host:port pair whose
// host is a literal loopback IP (127.0.0.1 or ::1) and whose port is an integer in 0..65535.
// Wildcards (0.0.0.0, ::), public IPs, private non-loopback IPs, IPv4-in-IPv6 mapped
// addresses, zone-qualified addresses, and hostnames (including "localhost") are rejected.
func ValidateLoopbackListen(listenAddr string) error {
	if listenAddr == "" {
		return errors.New("status listen address is required")
	}

	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid status listen address %q: %w", listenAddr, err)
	}
	if host == "" {
		return fmt.Errorf("status listen address %q must specify a literal loopback IP (127.0.0.1 or ::1)", listenAddr)
	}

	if _, err := strconv.ParseUint(portStr, 10, 16); err != nil {
		return fmt.Errorf("invalid status listen port %q: must be an integer in [0, 65535]", portStr)
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("status listen host %q must be a literal loopback IP (127.0.0.1 or ::1), not a hostname", host)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("status listen host %q must not contain a zone identifier", host)
	}
	if addr.Is4In6() {
		return fmt.Errorf("status listen host %q must not be an IPv4-in-IPv6 mapped address", host)
	}
	if addr != loopbackIPv4 && addr != loopbackIPv6 {
		return fmt.Errorf("status listen host %q must be a loopback IP (127.0.0.1 or ::1); non-loopback and wildcard binds are forbidden", host)
	}
	return nil
}

// Server serves loopback-only operational endpoints (/status, /healthz, and /metrics).
type Server struct {
	listenAddr string
	provider   SnapshotProvider
	httpServer *http.Server

	mu        sync.Mutex
	ln        net.Listener
	boundAddr string
	started   bool
	closed    bool
	done      chan struct{}
	serveErr  error
}

// NewServer creates a loopback-only JSON status HTTP server.
// It validates listenAddr and provider but does not bind a socket until Start is called.
func NewServer(listenAddr string, provider SnapshotProvider) (*Server, error) {
	if err := ValidateLoopbackListen(listenAddr); err != nil {
		return nil, err
	}
	if provider == nil {
		return nil, errors.New("status snapshot provider must not be nil")
	}

	s := &Server{
		listenAddr: listenAddr,
		provider:   provider,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/", s.handleNotFound)

	s.httpServer = &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		WriteTimeout:      defaultWriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
		MaxHeaderBytes:    defaultMaxHeaderBytes,
	}

	return s, nil
}

// Start re-verifies that the listen address is strictly loopback, binds the TCP socket,
// and begins serving HTTP requests in a background goroutine.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrServerClosed
	}
	if s.started {
		return ErrServerAlreadyStarted
	}

	// Defense-in-depth: re-verify loopback invariant immediately before binding.
	if err := ValidateLoopbackListen(s.listenAddr); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("listen status server on %s: %w", s.listenAddr, err)
	}

	done := make(chan struct{})
	s.ln = ln
	s.boundAddr = ln.Addr().String()
	s.started = true
	s.done = done

	go func() {
		defer close(done)
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.mu.Lock()
			s.serveErr = err
			s.mu.Unlock()
		}
	}()

	return nil
}

// Addr returns the actual bound network address (e.g. "127.0.0.1:43215") once started,
// or an empty string before Start succeeds.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.boundAddr
}

// Shutdown gracefully stops the HTTP server and waits for its serving goroutine to exit.
// Calling Shutdown before Start or more than once is safe.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.closed {
		done := s.done
		s.mu.Unlock()
		if done != nil {
			select {
			case <-done:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	s.closed = true
	started := s.started
	done := s.done
	srv := s.httpServer
	s.mu.Unlock()

	if !started {
		return nil
	}

	err := srv.Shutdown(ctx)
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			if err == nil {
				err = ctx.Err()
			}
		}
	}
	return err
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}

	snap := s.provider.Snapshot()
	if snap.RSTCanaryOK && !snap.Degraded {
		writeJSON(w, http.StatusOK, HealthResponse{
			OK:          true,
			RSTCanaryOK: true,
		})
		return
	}

	reason := strings.TrimSpace(snap.DegradedReason)
	if reason == "" {
		switch {
		case !snap.RSTCanaryOK && snap.Degraded:
			reason = "rst canary failed and instance degraded"
		case !snap.RSTCanaryOK:
			reason = "rst canary failed"
		default:
			reason = "instance degraded"
		}
	}

	writeJSON(w, http.StatusServiceUnavailable, unhealthyHealthResponse{
		OK:          false,
		RSTCanaryOK: snap.RSTCanaryOK,
		Degraded:    snap.Degraded,
		Reason:      reason,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}

	snap := s.provider.Snapshot()
	if snap.Sessions == nil {
		snap.Sessions = []SessionStatus{}
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}

	snap := s.provider.Snapshot()
	body := formatPrometheusMetrics(snap)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

var promLabelEscaper = strings.NewReplacer(
	`\`, `\\`,
	`"`, `\"`,
	"\n", `\n`,
)

func escapePromLabel(v string) string {
	return promLabelEscaper.Replace(v)
}

func formatPromFloat(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// formatPrometheusMetrics renders a Snapshot in standard Prometheus text exposition format 0.0.4
// with zero external dependencies.
func formatPrometheusMetrics(snap Snapshot) string {
	var b strings.Builder
	b.Grow(1536)

	writeMetric := func(name, mtype, help, value string) {
		b.WriteString("# HELP ")
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(help)
		b.WriteByte('\n')
		b.WriteString("# TYPE ")
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(mtype)
		b.WriteByte('\n')
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(value)
		b.WriteByte('\n')
	}

	writeMetric("paqet_ir_active_conns", "gauge", "Current number of active multiplexed tunnel streams/connections.", strconv.FormatInt(snap.ActiveStreams, 10))
	writeMetric("paqet_ir_tx_wire_bytes_total", "counter", "Total bytes transmitted on the raw wire.", strconv.FormatUint(snap.TxWireBytes, 10))
	writeMetric("paqet_ir_tx_payload_bytes_total", "counter", "Total application payload bytes transmitted.", strconv.FormatUint(snap.TxPayloadBytes, 10))
	writeMetric("paqet_ir_wire_overhead_ratio", "gauge", "Ratio of transmitted wire bytes to payload bytes.", formatPromFloat(snap.WireOverheadRatio))
	writeMetric("paqet_ir_btl_bw_mbps", "gauge", "Estimated bottleneck bandwidth in Mbps.", formatPromFloat(snap.BtlBwMbps))
	writeMetric("paqet_ir_srtt_ms", "gauge", "Smoothed round-trip time in milliseconds.", formatPromFloat(snap.SRTTMs))
	writeMetric("paqet_ir_loss_rate", "gauge", "Observed transport packet loss rate (0.0 to 1.0).", formatPromFloat(snap.LossRate))
	writeMetric("paqet_ir_fec_ratio", "gauge", "Active adaptive FEC parity-to-data ratio.", formatPromFloat(snap.FECRatio))
	writeMetric("paqet_ir_retransmit_rate", "gauge", "Observed transport retransmission rate (0.0 to 1.0).", formatPromFloat(snap.RetransmitRate))
	writeMetric("paqet_ir_udp_bypass_packets_total", "counter", "Total UDP datagrams delivered via low-jitter bypass.", strconv.FormatUint(snap.UDPBypassPackets, 10))
	writeMetric("paqet_ir_rst_leaks_total", "counter", "Total outbound kernel TCP RST leaks detected.", strconv.FormatUint(snap.RSTLeaks, 10))

	b.WriteString("# HELP paqet_ir_build_info Static runtime build and active engine configuration metadata.\n")
	b.WriteString("# TYPE paqet_ir_build_info gauge\n")
	fmt.Fprintf(&b, "paqet_ir_build_info{engine=\"%s\",firewall_backend=\"%s\",desync_strategy=\"%s\",cipher=\"%s\"} 1\n",
		escapePromLabel(snap.Engine),
		escapePromLabel(snap.FirewallBackend),
		escapePromLabel(snap.ActiveDesyncStrategy),
		escapePromLabel(snap.Cipher),
	)

	if len(snap.PathStats) > 0 {
		b.WriteString("# HELP paqet_ir_path_srtt_ms Smoothed round-trip time per multi-path subflow in milliseconds.\n")
		b.WriteString("# TYPE paqet_ir_path_srtt_ms gauge\n")
		for _, p := range snap.PathStats {
			fmt.Fprintf(&b, "paqet_ir_path_srtt_ms{session_id=\"%s\",path_id=\"%d\",family=\"%s\"} %s\n",
				escapePromLabel(p.SessionID), p.PathID, escapePromLabel(p.Family), formatPromFloat(p.SRTTMs))
		}

		b.WriteString("# HELP paqet_ir_path_loss_rate Observed packet loss rate per multi-path subflow (0.0 to 1.0).\n")
		b.WriteString("# TYPE paqet_ir_path_loss_rate gauge\n")
		for _, p := range snap.PathStats {
			fmt.Fprintf(&b, "paqet_ir_path_loss_rate{session_id=\"%s\",path_id=\"%d\",family=\"%s\"} %s\n",
				escapePromLabel(p.SessionID), p.PathID, escapePromLabel(p.Family), formatPromFloat(p.LossRate))
		}

		b.WriteString("# HELP paqet_ir_path_btl_bw_mbps Estimated bottleneck bandwidth per multi-path subflow in Mbps.\n")
		b.WriteString("# TYPE paqet_ir_path_btl_bw_mbps gauge\n")
		for _, p := range snap.PathStats {
			fmt.Fprintf(&b, "paqet_ir_path_btl_bw_mbps{session_id=\"%s\",path_id=\"%d\",family=\"%s\"} %s\n",
				escapePromLabel(p.SessionID), p.PathID, escapePromLabel(p.Family), formatPromFloat(p.BtlBwMbps))
		}

		b.WriteString("# HELP paqet_ir_path_degraded Whether the multi-path subflow is currently degraded (1) or healthy (0).\n")
		b.WriteString("# TYPE paqet_ir_path_degraded gauge\n")
		for _, p := range snap.PathStats {
			deg := 0
			if p.Degraded {
				deg = 1
			}
			fmt.Fprintf(&b, "paqet_ir_path_degraded{session_id=\"%s\",path_id=\"%d\",family=\"%s\"} %d\n",
				escapePromLabel(p.SessionID), p.PathID, escapePromLabel(p.Family), deg)
		}
	}

	return b.String()
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusNotFound, errorResponse{Error: "not found"})
}

func requireGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet {
		return true
	}
	w.Header().Set("Allow", http.MethodGet)
	writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
	return false
}

func writeJSON(w http.ResponseWriter, statusCode int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		body = []byte(`{"error":"failed to encode response"}`)
		statusCode = http.StatusInternalServerError
	}
	body = append(body, '\n')

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(statusCode)
	_, _ = w.Write(body)
}
