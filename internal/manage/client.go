package manage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"paqet/internal/status"
)

const (
	defaultStatusHTTPTimeout = 2 * time.Second
	defaultHealthWaitTimeout = 8 * time.Second
	healthPollInterval       = 300 * time.Millisecond
)

// StatusClient queries a running paqet-ir instance's loopback HTTP status API.
type StatusClient struct {
	HTTPClient *http.Client
}

// NewStatusClient creates a loopback HTTP client with bounded timeouts.
func NewStatusClient() *StatusClient {
	return &StatusClient{
		HTTPClient: &http.Client{
			Timeout: defaultStatusHTTPTimeout,
		},
	}
}

func (c *StatusClient) client() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: defaultStatusHTTPTimeout}
}

func statusBaseURL(listenAddr string) (string, error) {
	addr := strings.TrimSpace(listenAddr)
	if err := status.ValidateLoopbackListen(addr); err != nil {
		return "", err
	}
	return "http://" + addr, nil
}

// FetchStatus queries GET http://<listenAddr>/status and decodes all v3.0
// telemetry fields (engine, firewall_backend, active_desync_strategy, cipher,
// mtu, BtlBw/SRTT/Loss/FEC/Retransmit/Overhead/UDPBypass/RSTLeaks, path_stats)
// while remaining backward-compatible when older daemons omit optional fields.
func (c *StatusClient) FetchStatus(ctx context.Context, listenAddr string) (*status.Snapshot, error) {
	baseURL, err := statusBaseURL(listenAddr)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var snap status.Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return nil, fmt.Errorf("decode /status response: %w", err)
	}
	return &snap, nil
}

// FetchHealth queries GET http://<listenAddr>/healthz and returns the parsed HealthResponse
// plus the HTTP status code.
func (c *StatusClient) FetchHealth(ctx context.Context, listenAddr string) (*status.HealthResponse, int, error) {
	baseURL, err := statusBaseURL(listenAddr)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/healthz", nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var hr status.HealthResponse
	if err := json.Unmarshal(body, &hr); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decode /healthz response (HTTP %d): %w", resp.StatusCode, err)
	}
	return &hr, resp.StatusCode, nil
}

// VerifyHealthy polls /healthz and /status up to timeout until the restarted instance
// reports OK == true, RSTCanaryOK == true, and rst_leaks == 0.
func (c *StatusClient) VerifyHealthy(ctx context.Context, listenAddr string, timeout time.Duration) (*status.HealthResponse, *status.Snapshot, error) {
	if timeout <= 0 {
		timeout = defaultHealthWaitTimeout
	}
	deadline := time.Now().Add(timeout)
	var lastErr error

	for {
		hr, code, err := c.FetchHealth(ctx, listenAddr)
		if err == nil {
			if code != http.StatusOK || !hr.OK || !hr.RSTCanaryOK {
				reason := strings.TrimSpace(hr.Reason)
				if reason == "" {
					reason = fmt.Sprintf("HTTP %d, ok=%v, rst_canary_ok=%v", code, hr.OK, hr.RSTCanaryOK)
				}
				return hr, nil, fmt.Errorf("instance health check failed: %s", reason)
			}
			snap, sErr := c.FetchStatus(ctx, listenAddr)
			if sErr == nil {
				if snap.RSTLeaks > 0 {
					return hr, snap, fmt.Errorf("rst_leaks is %d (expected 0)", snap.RSTLeaks)
				}
				return hr, snap, nil
			}
			lastErr = sErr
		} else {
			lastErr = err
		}

		if time.Now().After(deadline) {
			return nil, nil, fmt.Errorf("timed out waiting for healthy /healthz on %s: %w", listenAddr, lastErr)
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(healthPollInterval):
		}
	}
}
