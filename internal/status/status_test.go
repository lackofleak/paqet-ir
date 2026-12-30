package status

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateLoopbackListen_RejectsNonLoopbackAndInvalid(t *testing.T) {
	rejected := []struct {
		name string
		addr string
	}{
		{name: "wildcard_ipv4", addr: "0.0.0.0:19101"},
		{name: "wildcard_ipv6", addr: "[::]:19101"},
		{name: "public_ipv4", addr: "203.0.113.5:19101"},
		{name: "private_ipv4", addr: "10.0.0.1:19101"},
		{name: "hostname_localhost", addr: "localhost:19101"},
		{name: "ipv4_in_ipv6_loopback", addr: "[::ffff:127.0.0.1]:19101"},
		{name: "ipv4_other_loopback_range", addr: "127.0.0.2:19101"},
		{name: "ipv6_with_zone", addr: "[::1%lo]:19101"},
		{name: "empty_host", addr: ":19101"},
		{name: "empty_string", addr: ""},
		{name: "missing_port", addr: "127.0.0.1"},
		{name: "negative_port", addr: "127.0.0.1:-1"},
		{name: "plus_port", addr: "127.0.0.1:+80"},
		{name: "port_overflow", addr: "127.0.0.1:65536"},
		{name: "non_numeric_port", addr: "127.0.0.1:http"},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateLoopbackListen(tc.addr); err == nil {
				t.Fatalf("ValidateLoopbackListen(%q) = nil, want error", tc.addr)
			}
			if _, err := NewServer(tc.addr, SnapshotFunc(func() Snapshot { return Snapshot{} })); err == nil {
				t.Fatalf("NewServer(%q) = nil error, want error", tc.addr)
			}
		})
	}
}

func TestValidateLoopbackListen_AcceptsLoopback(t *testing.T) {
	accepted := []string{
		"127.0.0.1:0",
		"127.0.0.1:19101",
		"127.0.0.1:65535",
		"[::1]:0",
		"[::1]:19101",
	}

	for _, addr := range accepted {
		if err := ValidateLoopbackListen(addr); err != nil {
			t.Fatalf("ValidateLoopbackListen(%q) unexpected error: %v", addr, err)
		}
	}
}

func TestNewServer_RejectsNilProvider(t *testing.T) {
	if _, err := NewServer("127.0.0.1:0", nil); err == nil {
		t.Fatal("NewServer with nil provider succeeded, want error")
	}
}

func newTestHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{}
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: tr,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return client
}

func TestServer_BindLoopbackIPv4AndIPv6(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		client := newTestHTTPClient(t)
		srv, err := NewServer("127.0.0.1:0", SnapshotFunc(func() Snapshot {
			return Snapshot{RSTCanaryOK: true}
		}))
		if err != nil {
			t.Fatalf("NewServer IPv4 failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start IPv4 failed: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				t.Fatalf("Shutdown IPv4 failed: %v", err)
			}
		}()

		addr := srv.Addr()
		if !strings.HasPrefix(addr, "127.0.0.1:") {
			t.Fatalf("unexpected IPv4 bound addr %q", addr)
		}

		resp, err := client.Get("http://" + addr + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz over IPv4 failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		probe, err := net.Listen("tcp", "[::1]:0")
		if err != nil {
			t.Skipf("host lacks IPv6 loopback support: %v", err)
		}
		_ = probe.Close()

		client := newTestHTTPClient(t)
		srv, err := NewServer("[::1]:0", SnapshotFunc(func() Snapshot {
			return Snapshot{RSTCanaryOK: true}
		}))
		if err != nil {
			t.Fatalf("NewServer IPv6 failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start IPv6 failed: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				t.Fatalf("Shutdown IPv6 failed: %v", err)
			}
		}()

		addr := srv.Addr()
		if !strings.HasPrefix(addr, "[::1]:") {
			t.Fatalf("unexpected IPv6 bound addr %q", addr)
		}

		resp, err := client.Get("http://" + addr + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz over IPv6 failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
	})
}

func TestServer_HealthzTransitions(t *testing.T) {
	var (
		mu   sync.Mutex
		snap = Snapshot{RSTCanaryOK: true}
	)
	setSnap := func(next Snapshot) {
		mu.Lock()
		snap = next
		mu.Unlock()
	}

	srv, err := NewServer("127.0.0.1:0", SnapshotFunc(func() Snapshot {
		mu.Lock()
		defer mu.Unlock()
		return snap
	}))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	client := newTestHTTPClient(t)
	url := "http://" + srv.Addr() + "/healthz"

	t.Run("healthy_200", func(t *testing.T) {
		setSnap(Snapshot{RSTCanaryOK: true, Degraded: false})
		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Fatalf("Content-Type = %q, want application/json", ct)
		}

		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("unmarshal body %q: %v", string(raw), err)
		}
		if got["ok"] != true || got["rst_canary_ok"] != true {
			t.Fatalf("unexpected healthy body: %s", string(raw))
		}
		if len(got) != 2 {
			t.Fatalf("expected exact 2 keys for healthy response, got %s", string(raw))
		}
	})

	t.Run("rst_canary_failed_503", func(t *testing.T) {
		setSnap(Snapshot{RSTCanaryOK: false, RSTLeaks: 2})
		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}

		var got map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if got["ok"] != false || got["rst_canary_ok"] != false || got["degraded"] != false {
			t.Fatalf("unexpected 503 payload: %#v", got)
		}
		if reason, _ := got["reason"].(string); reason == "" {
			t.Fatalf("expected non-empty reason in 503 payload: %#v", got)
		}
	})

	t.Run("degraded_503", func(t *testing.T) {
		setSnap(Snapshot{
			RSTCanaryOK:    true,
			Degraded:       true,
			DegradedReason: "both ipv4 and ipv6 probes failing",
		})
		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}

		var got HealthResponse
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if got.OK || !got.RSTCanaryOK || !got.Degraded || got.Reason != "both ipv4 and ipv6 probes failing" {
			t.Fatalf("unexpected degraded payload: %+v", got)
		}
	})
}

func TestServer_StatusSchemaAndNonNullSessions(t *testing.T) {
	t.Run("empty_sessions_marshals_as_array", func(t *testing.T) {
		srv, err := NewServer("127.0.0.1:0", SnapshotFunc(func() Snapshot {
			return Snapshot{
				Instance:       "iran-main",
				Role:           "iran",
				Profile:        "balanced",
				ActiveFamily:   "ipv6",
				FailoverState:  "preferred",
				IdleSleeping:   true,
				RSTCanaryOK:    true,
				RSTLeaks:       0,
				TotalRotations: 4,
				ActiveStreams:  0,
				Sessions:       nil, // explicitly nil -> must marshal as []
			}
		}))
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()

		client := newTestHTTPClient(t)
		resp, err := client.Get("http://" + srv.Addr() + "/status")
		if err != nil {
			t.Fatalf("GET /status failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Fatalf("Content-Type = %q, want application/json", ct)
		}

		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if !strings.Contains(string(raw), `"sessions":[]`) {
			t.Fatalf("expected non-null empty sessions array in %s", string(raw))
		}
	})

	t.Run("populated_snapshot_exact_fields", func(t *testing.T) {
		want := Snapshot{
			Instance:        "kharej-01",
			Role:            "kharej",
			Profile:         "gaming",
			FirewallBackend: "ebpf_tcx",
			ActiveFamily:    "ipv4",
			FailoverState:   "failover",
			LinkSnapshot: &LinkSnapshotView{
				InterfaceName: "eth0",
				LocalMAC:      "52:54:00:12:34:56",
				IPv4: &FamilyLinkView{
					InterfaceName: "eth0",
					LocalIP:       "198.51.100.10",
					GatewayIP:     "198.51.100.1",
					GatewayMAC:    "aa:bb:cc:dd:ee:ff",
				},
				IPv6: &FamilyLinkView{
					InterfaceName: "eth0",
					LocalIP:       "2001:db8::10",
					GatewayIP:     "fe80::1",
					GatewayMAC:    "11:22:33:44:55:66",
				},
			},
			IdleSleeping:   false,
			RSTCanaryOK:    true,
			RSTLeaks:       1,
			TotalRotations: 12,
			ActiveStreams:  7,
			Degraded:       true,
			DegradedReason: "ipv6 probe timeout",
			Sessions: []SessionStatus{
				{
					ID:            "sess-1",
					Family:        "ipv4",
					LocalAddr:     "198.51.100.10:42311",
					RemoteAddr:    "203.0.113.20:443",
					AgeSec:        123.5,
					Draining:      false,
					ActiveStreams: 7,
					BytesTx:       1048576,
					BytesRx:       2097152,
					RTTMs:         42,
				},
			},
		}

		srv, err := NewServer("127.0.0.1:0", SnapshotFunc(func() Snapshot {
			return want
		}))
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()

		client := newTestHTTPClient(t)
		resp, err := client.Get("http://" + srv.Addr() + "/status")
		if err != nil {
			t.Fatalf("GET /status failed: %v", err)
		}
		defer resp.Body.Close()

		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}

		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatalf("unmarshal raw map: %v", err)
		}
		expectedKeys := []string{
			"instance",
			"role",
			"profile",
			"firewall_backend",
			"active_family",
			"failover_state",
			"link_snapshot",
			"idle_sleeping",
			"rst_canary_ok",
			"rst_leaks",
			"total_rotations",
			"active_streams",
			"degraded",
			"degraded_reason",
			"sessions",
		}
		for _, k := range expectedKeys {
			if _, ok := fields[k]; !ok {
				t.Fatalf("missing expected JSON key %q in %s", k, string(raw))
			}
		}

		var got Snapshot
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("unmarshal Snapshot: %v", err)
		}
		if got.Instance != want.Instance ||
			got.Role != want.Role ||
			got.Profile != want.Profile ||
			got.FirewallBackend != want.FirewallBackend ||
			got.ActiveFamily != want.ActiveFamily ||
			got.FailoverState != want.FailoverState ||
			got.IdleSleeping != want.IdleSleeping ||
			got.RSTCanaryOK != want.RSTCanaryOK ||
			got.RSTLeaks != want.RSTLeaks ||
			got.TotalRotations != want.TotalRotations ||
			got.ActiveStreams != want.ActiveStreams ||
			got.Degraded != want.Degraded ||
			got.DegradedReason != want.DegradedReason {
			t.Fatalf("decoded snapshot mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
		if got.LinkSnapshot == nil || got.LinkSnapshot.IPv4 == nil || got.LinkSnapshot.IPv6 == nil {
			t.Fatalf("link_snapshot missing fields: %+v", got.LinkSnapshot)
		}
		if *got.LinkSnapshot.IPv4 != *want.LinkSnapshot.IPv4 || *got.LinkSnapshot.IPv6 != *want.LinkSnapshot.IPv6 {
			t.Fatalf("link_snapshot mismatch: got %+v, want %+v", got.LinkSnapshot, want.LinkSnapshot)
		}
		if len(got.Sessions) != 1 || !reflect.DeepEqual(got.Sessions[0], want.Sessions[0]) {
			t.Fatalf("sessions mismatch: got %+v, want %+v", got.Sessions, want.Sessions)
		}
	})
}

func TestServer_MethodNotAllowedAndShutdown(t *testing.T) {
	srv, err := NewServer("127.0.0.1:0", SnapshotFunc(func() Snapshot {
		return Snapshot{RSTCanaryOK: true}
	}))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Second Start must fail cleanly.
	if err := srv.Start(); err == nil {
		t.Fatal("second Start() succeeded, want error")
	}

	client := newTestHTTPClient(t)
	baseURL := "http://" + srv.Addr()
	for _, endpoint := range []string{"/status", "/healthz", "/metrics"} {
		resp, err := client.Post(baseURL+endpoint, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("POST %s failed: %v", endpoint, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s status = %d, want 405", endpoint, resp.StatusCode)
		}
		if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
			t.Fatalf("POST %s Allow = %q, want GET", endpoint, allow)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Fatalf("POST %s Content-Type = %q, want application/json", endpoint, ct)
		}
	}

	// Unknown route returns 404 JSON.
	resp, err := client.Get(baseURL + "/unknown")
	if err != nil {
		t.Fatalf("GET /unknown failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /unknown status = %d, want 404", resp.StatusCode)
	}

	// Clean Shutdown (and idempotent second Shutdown).
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("second Shutdown failed: %v", err)
	}

	// Connections after Shutdown must be refused.
	postShutdownClient := &http.Client{Timeout: 500 * time.Millisecond}
	if resp, err := postShutdownClient.Get(baseURL + "/healthz"); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		t.Fatal("GET /healthz after Shutdown unexpectedly succeeded")
	}
}

func TestServer_StartReverifiesLoopback(t *testing.T) {
	srv, err := NewServer("127.0.0.1:0", SnapshotFunc(func() Snapshot {
		return Snapshot{RSTCanaryOK: true}
	}))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	// Simulate tampered listenAddr to ensure Start re-validates before net.Listen.
	srv.listenAddr = "0.0.0.0:0"
	if err := srv.Start(); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		t.Fatal("Start with tampered non-loopback listenAddr succeeded, want error")
	}
}

func TestServer_PrometheusMetricsEndpoint(t *testing.T) {
	snap := Snapshot{
		Instance:             "eu01",
		Role:                 "iran",
		Engine:               "v2",
		FirewallBackend:      `ebpf_tcx"quoted\path` + "\nline2",
		ActiveDesyncStrategy: "split_disorder",
		Cipher:               "aes128gcm",
		MTU:                  1320,
		ActiveStreams:        12,
		TxWireBytes:          1120000,
		TxPayloadBytes:       1000000,
		WireOverheadRatio:    1.12,
		BtlBwMbps:            94.5,
		SRTTMs:               41.25,
		LossRate:             0.015,
		FECRatio:             0.1,
		RetransmitRate:       0.008,
		UDPBypassPackets:     420,
		RSTLeaks:             0,
		RSTCanaryOK:          true,
		PathStats: []PathStatus{
			{
				SessionID: "sess-1",
				PathID:    0,
				Family:    "ipv6",
				SRTTMs:    38.5,
				LossRate:  0.005,
				BtlBwMbps: 62.5,
				Degraded:  false,
			},
			{
				SessionID: "sess-1",
				PathID:    1,
				Family:    "ipv4",
				SRTTMs:    54.2,
				LossRate:  0.04,
				BtlBwMbps: 32.0,
				Degraded:  true,
			},
		},
	}

	srv, err := NewServer("127.0.0.1:0", SnapshotFunc(func() Snapshot { return snap }))
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	client := newTestHTTPClient(t)
	resp, err := client.Get("http://" + srv.Addr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	wantCT := "text/plain; version=0.0.4; charset=utf-8"
	if ct := resp.Header.Get("Content-Type"); ct != wantCT {
		t.Fatalf("Content-Type = %q, want %q", ct, wantCT)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics body: %v", err)
	}
	body := string(raw)

	wantLines := []string{
		"# TYPE paqet_ir_active_conns gauge",
		"paqet_ir_active_conns 12",
		"# TYPE paqet_ir_tx_wire_bytes_total counter",
		"paqet_ir_tx_wire_bytes_total 1120000",
		"# TYPE paqet_ir_tx_payload_bytes_total counter",
		"paqet_ir_tx_payload_bytes_total 1000000",
		"paqet_ir_wire_overhead_ratio 1.12",
		"paqet_ir_btl_bw_mbps 94.5",
		"paqet_ir_srtt_ms 41.25",
		"paqet_ir_loss_rate 0.015",
		"paqet_ir_fec_ratio 0.1",
		"paqet_ir_retransmit_rate 0.008",
		"paqet_ir_udp_bypass_packets_total 420",
		"paqet_ir_rst_leaks_total 0",
		`paqet_ir_build_info{engine="v2",firewall_backend="ebpf_tcx\"quoted\\path\nline2",desync_strategy="split_disorder",cipher="aes128gcm"} 1`,
		`paqet_ir_path_srtt_ms{session_id="sess-1",path_id="0",family="ipv6"} 38.5`,
		`paqet_ir_path_srtt_ms{session_id="sess-1",path_id="1",family="ipv4"} 54.2`,
		`paqet_ir_path_loss_rate{session_id="sess-1",path_id="0",family="ipv6"} 0.005`,
		`paqet_ir_path_loss_rate{session_id="sess-1",path_id="1",family="ipv4"} 0.04`,
		`paqet_ir_path_btl_bw_mbps{session_id="sess-1",path_id="0",family="ipv6"} 62.5`,
		`paqet_ir_path_btl_bw_mbps{session_id="sess-1",path_id="1",family="ipv4"} 32`,
		`paqet_ir_path_degraded{session_id="sess-1",path_id="0",family="ipv6"} 0`,
		`paqet_ir_path_degraded{session_id="sess-1",path_id="1",family="ipv4"} 1`,
	}
	for _, want := range wantLines {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing expected line %q\nfull body:\n%s", want, body)
		}
	}
}

func TestServer_PrometheusMetrics_MultiSessionNoDuplicateSeries(t *testing.T) {
	snap := Snapshot{
		Instance:    "eu01",
		Role:        "iran",
		Engine:      "v2",
		RSTCanaryOK: true,
		PathStats: []PathStatus{
			{
				SessionID: "sess-1",
				PathID:    0,
				Family:    "ipv6",
				SRTTMs:    41.2,
				LossRate:  0.01,
				BtlBwMbps: 85.0,
				Degraded:  false,
			},
			{
				SessionID: "sess-2",
				PathID:    0,
				Family:    "ipv6",
				SRTTMs:    43.8,
				LossRate:  0.02,
				BtlBwMbps: 92.0,
				Degraded:  false,
			},
		},
	}

	body := formatPrometheusMetrics(snap)
	seen := make(map[string]int)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			t.Fatalf("malformed Prometheus metric line: %q", line)
		}
		series := fields[0]
		seen[series]++
		if seen[series] > 1 {
			t.Fatalf("duplicate Prometheus series detected: %q\nfull body:\n%s", series, body)
		}
	}

	for _, want := range []string{
		`paqet_ir_path_srtt_ms{session_id="sess-1",path_id="0",family="ipv6"} 41.2`,
		`paqet_ir_path_srtt_ms{session_id="sess-2",path_id="0",family="ipv6"} 43.8`,
		`paqet_ir_path_loss_rate{session_id="sess-1",path_id="0",family="ipv6"} 0.01`,
		`paqet_ir_path_loss_rate{session_id="sess-2",path_id="0",family="ipv6"} 0.02`,
		`paqet_ir_path_btl_bw_mbps{session_id="sess-1",path_id="0",family="ipv6"} 85`,
		`paqet_ir_path_btl_bw_mbps{session_id="sess-2",path_id="0",family="ipv6"} 92`,
		`paqet_ir_path_degraded{session_id="sess-1",path_id="0",family="ipv6"} 0`,
		`paqet_ir_path_degraded{session_id="sess-2",path_id="0",family="ipv6"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing expected multi-session line %q\nfull body:\n%s", want, body)
		}
	}
}
