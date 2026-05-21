package block

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

type Client struct {
	baseURL    string
	httpClient *http.Client
}

func NewClient(baseURL string) *Client {
	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

type BlockIPRequest struct {
	IP       string `json:"ip"`
	Reason   uint32 `json:"reason"`
	Duration string `json:"duration,omitempty"`
}

type BlockIPResponse struct {
	Status   string `json:"status"`
	IP       string `json:"ip"`
	Reason   uint32 `json:"reason"`
	Duration string `json:"duration,omitempty"`
}

func (c *Client) BlockIP(ctx context.Context, ip net.IP, reason string, duration time.Duration) error {
	ipStr := ip.String()

	reasonCode := uint32(99)
	switch reason {
	case "SQL injection pattern detected":
		reasonCode = 1
	case "XSS pattern detected":
		reasonCode = 2
	case "Remote code execution pattern detected":
		reasonCode = 3
	case "Path traversal pattern detected":
		reasonCode = 4
	}

	req := BlockIPRequest{
		IP:       ipStr,
		Reason:   reasonCode,
		Duration: duration.String(),
	}

	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/v1/block/ip", bytes.NewBuffer(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to send block request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("block request failed with status %d", resp.StatusCode)
	}

	return nil
}

func (c *Client) UnblockIP(ctx context.Context, ip net.IP) error {
	ipStr := ip.String()

	req := struct {
		IP string `json:"ip"`
	}{IP: ipStr}

	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/v1/unblock/ip", bytes.NewBuffer(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to send unblock request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unblock request failed with status %d", resp.StatusCode)
	}

	return nil
}

type BlockedIPEntry struct {
	IP             string `json:"ip"`
	BlockedAt      string `json:"blocked_at"`
	ExpireAt       string `json:"expire_at"`
	BlockReason    uint32 `json:"block_reason"`
	BlockedPackets uint32 `json:"blocked_packets"`
}

type BlockedIPsResponse struct {
	Count       int               `json:"count"`
	BlockedIPs  []BlockedIPEntry  `json:"blocked_ips"`
}

func (c *Client) GetBlockedIPs(ctx context.Context) (*BlockedIPsResponse, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/api/v1/blocked", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to get blocked IPs: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get blocked IPs failed with status %d", resp.StatusCode)
	}

	var result BlockedIPsResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

func (c *Client) EnableBlocking(ctx context.Context, enabled bool) error {
	req := struct {
		Enabled bool `json:"enabled"`
	}{Enabled: enabled}

	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/v1/block/enable", bytes.NewBuffer(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to send enable request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enable blocking failed with status %d", resp.StatusCode)
	}

	return nil
}
