package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/provider"
	"github.com/bmz1/airlock/internal/store"
)

const (
	daemonDataPort             = 8080
	maxDaemonJSONResponseBytes = 16 << 20 // 16 MiB cap on guest JSON RPC responses
)

type daemonClient struct {
	provider     provider.Provider
	rpcClient    *http.Client
	streamClient *http.Client
}

func newDaemonClient(p provider.Provider) *daemonClient {
	// Do not set a short ResponseHeaderTimeout here: blocking /cmd (wait:true)
	// and /snapshot/upload|restore hold headers until completion.
	// Overall RPC duration is bounded by rpcClient.Timeout and request contexts.
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 32,
	}
	return &daemonClient{
		provider: p,
		// Standard RPCs use an explicit upper bound; streaming endpoints rely on request context cancellation.
		rpcClient:    &http.Client{Transport: transport, Timeout: 5 * time.Minute},
		streamClient: &http.Client{Transport: transport},
	}
}

func (dc *daemonClient) doRequest(ctx context.Context, client *http.Client, sb store.Sandbox, method, path string, body io.Reader, headers http.Header) (*http.Response, error) {
	authHeaders, err := dc.provider.AuthHeaders(ctx, sb.ProviderID, daemonDataPort)
	if err != nil {
		return nil, fmt.Errorf("provider auth headers: %w", err)
	}

	endpoint := strings.TrimRight(sb.Endpoint, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}

	for k, vals := range authHeaders {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if sb.DaemonSecret != "" {
		req.Header.Set(protocol.HeaderDaemonSecret, sb.DaemonSecret)
	}

	return client.Do(req)
}

func (dc *daemonClient) doJSON(ctx context.Context, sb store.Sandbox, method, path string, in any, out any) error {
	var body io.Reader
	headers := make(http.Header)
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
		headers.Set("Content-Type", "application/json")
	}

	resp, err := dc.doRequest(ctx, dc.rpcClient, sb, method, path, body, headers)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("daemon %s %s: %w", method, path, store.ErrNotFound)
		}
		if resp.StatusCode == http.StatusBadRequest {
			return fmt.Errorf("%w: %s", ErrInvalidInput, strings.TrimSpace(string(msg)))
		}
		return fmt.Errorf("daemon %s %s failed (%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDaemonJSONResponseBytes+1))
		if err != nil {
			return fmt.Errorf("read daemon response: %w", err)
		}
		if len(raw) > maxDaemonJSONResponseBytes {
			return fmt.Errorf("daemon %s %s response exceeds max size (%d bytes)", method, path, maxDaemonJSONResponseBytes)
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode daemon response: %w", err)
		}
	}
	return nil
}

func (dc *daemonClient) streamLogs(ctx context.Context, sb store.Sandbox, cmdID string) (*http.Response, error) {
	resp, err := dc.doRequest(ctx, dc.streamClient, sb, http.MethodGet, "/cmd/"+url.PathEscape(cmdID)+"/logs", nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("command %q: %w", cmdID, store.ErrNotFound)
		}
		return nil, fmt.Errorf("daemon stream logs failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return resp, nil
}
