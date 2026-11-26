package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/proxy"
	"github.com/bmz1/airlock/internal/store"
)

type fakeResolver struct {
	fn func(ctx context.Context, sandboxID string, port int) (string, http.Header, error)
}

func (f fakeResolver) PreviewTarget(ctx context.Context, sandboxID string, port int) (string, http.Header, error) {
	return f.fn(ctx, sandboxID, port)
}

func TestMatchHost(t *testing.T) {
	p := proxy.NewPreviewProxy(nil, "preview.airlock.local", nil)

	tests := []struct {
		host     string
		wantID   string
		wantPort int
		wantOK   bool
	}{
		{"3000-sbx_abc123.preview.airlock.local", "sbx_abc123", 3000, true},
		{"3000-sbx_abc123.preview.airlock.local:8088", "sbx_abc123", 3000, true},
		{"3000-sbx_abc123.preview.airlock.local.", "sbx_abc123", 3000, true},
		{"evil.3000-sbx_abc123.preview.airlock.local", "", 0, false},
		{"0-sbx_abc123.preview.airlock.local", "", 0, false},
		{"70000-sbx_abc123.preview.airlock.local", "", 0, false},
		{"[::1]:8088", "", 0, false},
		{"api.airlock.local", "", 0, false},
	}

	for _, tc := range tests {
		id, port, ok := p.MatchHost(tc.host)
		if ok != tc.wantOK || id != tc.wantID || port != tc.wantPort {
			t.Errorf("MatchHost(%q) = (%q, %d, %v), want (%q, %d, %v)",
				tc.host, id, port, ok, tc.wantID, tc.wantPort, tc.wantOK)
		}
	}
}

func TestServePathProxyStatusCodes(t *testing.T) {
	p := proxy.NewPreviewProxy(fakeResolver{
		fn: func(_ context.Context, sandboxID string, _ int) (string, http.Header, error) {
			if sandboxID == "missing" {
				return "", nil, store.ErrNotFound
			}
			return "", nil, core.ErrForbidden
		},
	}, "preview.airlock.local", nil)

	mux := http.NewServeMux()
	mux.HandleFunc("/preview/{id}/{port}", p.ServePathProxy)
	mux.HandleFunc("/preview/{id}/{port}/{rest...}", p.ServePathProxy)

	for _, tc := range []struct {
		path       string
		wantStatus int
	}{
		{"/preview/sbx1/0/foo", http.StatusBadRequest},
		{"/preview/sbx1/99999/foo", http.StatusBadRequest},
		{"/preview/missing/3000/foo", http.StatusNotFound},
		{"/preview/sbx1/3000/foo", http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Errorf("GET %s = %d, want %d", tc.path, rec.Code, tc.wantStatus)
		}
	}
}
