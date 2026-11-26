package proxy_test

import (
	"context"
	"io"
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

func TestPreviewProxyStripsCredentialsAndNormalizesPortPath(t *testing.T) {
	var (
		gotPath     string
		gotAuth     string
		gotCookie   string
		gotSecret   string
		gotProxyHdr string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotSecret = r.Header.Get("X-Airlock-Secret")
		gotProxyHdr = r.Header.Get("X-aws-proxy-port")
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)

	p := proxy.NewPreviewProxy(fakeResolver{
		fn: func(_ context.Context, _ string, _ int) (string, http.Header, error) {
			h := make(http.Header)
			h.Set("X-aws-proxy-port", "3000")
			return upstream.URL, h, nil
		},
	}, "preview.airlock.local", nil)

	mux := http.NewServeMux()
	mux.HandleFunc("/preview/{id}/{port}/{rest...}", p.ServePathProxy)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// Use non-canonical leading-zero port "03000" + sensitive Control Plane headers.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/preview/sbx1/03000/app/index", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer master-api-key")
	req.Header.Set("Cookie", "session=secret-cookie")
	req.Header.Set("X-Airlock-Secret", "daemon-secret")

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if gotPath != "/app/index" {
		t.Errorf("upstream path = %q, want /app/index", gotPath)
	}
	if gotAuth != "" || gotCookie != "" || gotSecret != "" {
		t.Errorf("leaked headers to sandbox app: auth=%q cookie=%q secret=%q", gotAuth, gotCookie, gotSecret)
	}
	if gotProxyHdr != "3000" {
		t.Errorf("X-aws-proxy-port = %q, want 3000", gotProxyHdr)
	}
}
