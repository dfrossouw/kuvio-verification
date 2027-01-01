package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client is the provider agent's typed HTTP client.
type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
}

func New(base, token string) *Client {
	return &Client{
		Base:  strings.TrimRight(base, "/") + "/api/v1",
		Token: token,
		HTTP:  &http.Client{Timeout: 20 * time.Second},
	}
}

type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return e.Message }

// Do performs a JSON request. A 204 returns nil data.
func (c *Client) Do(method, path string, body any) (map[string]any, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.Base+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach Kuvio API at %s: %w", c.Base, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	out := map[string]any{}
	if len(raw) > 0 {
		var decoded any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("invalid API response (%d): %s", resp.StatusCode, string(raw))
		}
		switch v := decoded.(type) {
		case map[string]any:
			out = v
		case []any:
			out["data"] = v
		default:
			out["value"] = v
		}
	}
	if resp.StatusCode >= 400 {
		code, _ := out["error"].(string)
		msg, _ := out["message"].(string)
		if code == "" {
			code = "http_error"
		}
		if msg == "" {
			msg = fmt.Sprintf("request failed (HTTP %d)", resp.StatusCode)
		}
		return out, &APIError{Status: resp.StatusCode, Code: code, Message: msg}
	}
	return out, nil
}

func (c *Client) Get(path string) (map[string]any, error) { return c.Do(http.MethodGet, path, nil) }
func (c *Client) Post(path string, body any) (map[string]any, error) {
	return c.Do(http.MethodPost, path, body)
}
func (c *Client) Put(path string, body any) (map[string]any, error) {
	return c.Do(http.MethodPut, path, body)
}
func (c *Client) Delete(path string) (map[string]any, error) {
	return c.Do(http.MethodDelete, path, nil)
}

func (c *Client) Health() (map[string]any, error)   { return c.Get("/health") }
func (c *Client) Me() (map[string]any, error)       { return c.Get("/auth/me") }
func (c *Client) Status() (map[string]any, error)   { return c.Get("/provider/status") }
func (c *Client) Earnings() (map[string]any, error) { return c.Get("/provider/earnings") }
func (c *Client) Schedules() ([]any, error) {
	out, err := c.Get("/provider/schedule")
	if err != nil {
		return nil, err
	}
	return asArray(out), nil
}
func (c *Client) Nodes() ([]any, error) {
	out, err := c.Get("/provider/nodes")
	if err != nil {
		return nil, err
	}
	return asArray(out), nil
}
func (c *Client) RegisterNode(in any) (map[string]any, error) { return c.Post("/provider/nodes", in) }
func (c *Client) Heartbeat(nodeID string, in any) (map[string]any, error) {
	return c.Post("/provider/nodes/"+nodeID+"/heartbeat", in)
}
func (c *Client) Offline(nodeID string) (map[string]any, error) {
	return c.Post("/provider/nodes/"+nodeID+"/offline", map[string]any{})
}
func (c *Client) DeleteNode(nodeID string) (map[string]any, error) {
	return c.Delete("/provider/nodes/" + nodeID)
}
func (c *Client) Claim(nodeID string) (map[string]any, error) {
	return c.Post("/provider/nodes/jobs/claim", map[string]any{"node_id": nodeID})
}
func (c *Client) Report(executionID string, in any) (map[string]any, error) {
	return c.Post("/provider/nodes/jobs/"+executionID+"/result", in)
}
func (c *Client) Withdraw(amount float64, destination string) (map[string]any, error) {
	return c.Post("/provider/withdraw", map[string]any{"amount": amount, "bank_account": destination})
}
func (c *Client) Pause() (map[string]any, error) {
	return c.Post("/provider/status/pause", map[string]any{})
}
func (c *Client) Resume() (map[string]any, error) {
	return c.Post("/provider/status/resume", map[string]any{})
}

// asArray extracts the JSON array from an API response that may be
// {"nodes": [...]}, {"schedules": [...]} or a bare array (converted to map
// with numeric keys by some clients).
func asArray(out map[string]any) []any {
	for _, key := range []string{"nodes", "schedules", "data", "functions", "withdrawals"} {
		if v, ok := out[key].([]any); ok {
			return v
		}
	}
	for _, v := range out {
		if arr, ok := v.([]any); ok {
			return arr
		}
	}
	return []any{}
}
