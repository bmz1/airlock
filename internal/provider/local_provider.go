package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bmz1/airlock/internal/guest"
	"github.com/bmz1/airlock/internal/protocol"
)

type localHTTPServer struct {
	srv *http.Server
	ln  net.Listener
	url string
}

func startLocalHTTPServer(h http.Handler) (*localHTTPServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return &localHTTPServer{
		srv: srv,
		ln:  ln,
		url: "http://" + ln.Addr().String(),
	}, nil
}

func (l *localHTTPServer) close(ctx context.Context) {
	_ = l.srv.Shutdown(ctx)
}

type localInstance struct {
	id           string
	workspaceDir string
	guestSrv     *guest.Server
	dataSrv      *localHTTPServer
	hookSrv      *localHTTPServer
	startedAt    time.Time
}

// LocalProvider runs real in-process airlockd guest servers + local snapshot blob storage
// using net.Listen + http.Server (no net/http/httptest dependency in production binaries).
type LocalProvider struct {
	rootDir      string
	logger       *slog.Logger
	httpClient   *http.Client
	blobSrv      *localHTTPServer
	allowPreview bool

	mu        sync.RWMutex
	instances map[string]*localInstance
	blobs     map[string][]byte
}

// SetAllowPreview enables or disables proxying preview ports to host 127.0.0.1 in local dev mode.
// Disabled by default to prevent SSRF against arbitrary services bound to localhost.
func (lp *LocalProvider) SetAllowPreview(allow bool) {
	lp.mu.Lock()
	lp.allowPreview = allow
	lp.mu.Unlock()
}

// NewLocalProvider creates a LocalProvider rooted in rootDir (or os.TempDir if empty).
func NewLocalProvider(rootDir string, logger *slog.Logger) (*LocalProvider, error) {
	if rootDir == "" {
		var err error
		rootDir, err = os.MkdirTemp("", "airlock-local-*")
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	lp := &LocalProvider{
		rootDir:    rootDir,
		logger:     logger,
		httpClient: &http.Client{Timeout: 15 * time.Second},
		instances:  make(map[string]*localInstance),
		blobs:      make(map[string][]byte),
	}

	blobSrv, err := startLocalHTTPServer(http.HandlerFunc(lp.handleBlob))
	if err != nil {
		return nil, fmt.Errorf("start local blob server: %w", err)
	}
	lp.blobSrv = blobSrv
	return lp, nil
}

// Close shuts down all running local instances and the snapshot blob server.
func (lp *LocalProvider) Close() {
	lp.mu.Lock()
	instances := slices.Collect(maps.Values(lp.instances))
	lp.instances = make(map[string]*localInstance)
	lp.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, inst := range instances {
		inst.dataSrv.close(ctx)
		inst.hookSrv.close(ctx)
		inst.guestSrv.Shutdown(ctx)
	}
	lp.blobSrv.close(ctx)
}

func (lp *LocalProvider) Start(ctx context.Context, spec StartSpec) (InstanceInfo, error) {
	id := "localvm_" + strings.ToLower(rand.Text()[:12])
	wsDir := filepath.Join(lp.rootDir, id, "workspace")
	mountDir := filepath.Join(lp.rootDir, id, "mnt")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		return InstanceInfo{}, err
	}

	gs, err := guest.NewServer(guest.Config{
		WorkspaceDir: wsDir,
		BaseMountDir: mountDir,
		Logger:       lp.logger,
	})
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("init local guest server: %w", err)
	}
	dataSrv, err := startLocalHTTPServer(gs.DataHandler())
	if err != nil {
		gs.Shutdown(ctx)
		return InstanceInfo{}, err
	}
	hookSrv, err := startLocalHTTPServer(gs.HookHandler())
	if err != nil {
		dataSrv.close(ctx)
		gs.Shutdown(ctx)
		return InstanceInfo{}, err
	}

	// Invoke the exact AWS Lambda MicroVM /run hook contract so initialization is identical.
	body, err := json.Marshal(spec.RunHookPayload)
	if err != nil {
		dataSrv.close(ctx)
		hookSrv.close(ctx)
		gs.Shutdown(ctx)
		return InstanceInfo{}, err
	}
	if err := lp.postHook(ctx, hookSrv.url+"/aws/lambda-microvms/runtime/v1/run", body); err != nil {
		dataSrv.close(ctx)
		hookSrv.close(ctx)
		gs.Shutdown(ctx)
		return InstanceInfo{}, fmt.Errorf("local /run hook: %w", err)
	}

	now := time.Now().UTC()
	inst := &localInstance{
		id:           id,
		workspaceDir: wsDir,
		guestSrv:     gs,
		dataSrv:      dataSrv,
		hookSrv:      hookSrv,
		startedAt:    now,
	}

	lp.mu.Lock()
	lp.instances[id] = inst
	lp.mu.Unlock()

	return InstanceInfo{
		ProviderID: id,
		Endpoint:   dataSrv.url,
		State:      "RUNNING",
		StartedAt:  now,
	}, nil
}

func (lp *LocalProvider) Suspend(ctx context.Context, providerID string) error {
	lp.mu.RLock()
	inst, ok := lp.instances[providerID]
	lp.mu.RUnlock()
	if !ok {
		return fmt.Errorf("local instance %q not found", providerID)
	}
	return lp.postHook(ctx, inst.hookSrv.url+"/aws/lambda-microvms/runtime/v1/suspend", nil)
}

func (lp *LocalProvider) Resume(ctx context.Context, providerID string) (InstanceInfo, error) {
	lp.mu.RLock()
	inst, ok := lp.instances[providerID]
	lp.mu.RUnlock()
	if !ok {
		return InstanceInfo{}, fmt.Errorf("local instance %q not found", providerID)
	}
	if err := lp.postHook(ctx, inst.hookSrv.url+"/aws/lambda-microvms/runtime/v1/resume", nil); err != nil {
		return InstanceInfo{}, err
	}
	return InstanceInfo{
		ProviderID: inst.id,
		Endpoint:   inst.dataSrv.url,
		State:      "RUNNING",
		StartedAt:  inst.startedAt,
	}, nil
}

func (lp *LocalProvider) Terminate(ctx context.Context, providerID string) error {
	lp.mu.RLock()
	inst, ok := lp.instances[providerID]
	lp.mu.RUnlock()
	if !ok {
		return nil
	}
	if err := lp.postHook(ctx, inst.hookSrv.url+"/aws/lambda-microvms/runtime/v1/terminate", nil); err != nil {
		return err
	}
	lp.mu.Lock()
	delete(lp.instances, providerID)
	lp.mu.Unlock()
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	inst.dataSrv.close(shutdownCtx)
	inst.hookSrv.close(shutdownCtx)
	inst.guestSrv.Shutdown(shutdownCtx)
	_ = os.RemoveAll(filepath.Dir(inst.workspaceDir))
	return nil
}

func (lp *LocalProvider) AuthHeaders(_ context.Context, _ string, port int) (http.Header, error) {
	h := make(http.Header)
	h.Set("X-Airlock-Local-Port", strconv.Itoa(port))
	return h, nil
}

func (lp *LocalProvider) PreviewEndpoint(_ context.Context, _, _ string, port int) (string, http.Header, error) {
	lp.mu.RLock()
	allowed := lp.allowPreview
	lp.mu.RUnlock()
	if !allowed {
		return "", nil, errors.New("local preview proxying is disabled by default; set AIRLOCK_LOCAL_ALLOW_PREVIEW=true to enable")
	}
	return "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), http.Header{}, nil
}

func (lp *LocalProvider) ScopeS3Credentials(_ context.Context, _ protocol.MountSpec) (protocol.STSCredentials, error) {
	return protocol.STSCredentials{
		AccessKeyID:     "LOCAL_DEV_KEY",
		SecretAccessKey: "LOCAL_DEV_SECRET",
		SessionToken:    "LOCAL_DEV_TOKEN",
		Expiration:      time.Now().Add(time.Hour),
	}, nil
}

func (lp *LocalProvider) PresignSnapshotUpload(_ context.Context, key string) (string, error) {
	return lp.blobSrv.url + "/" + strings.TrimPrefix(key, "/"), nil
}

func (lp *LocalProvider) PresignSnapshotDownload(_ context.Context, key string) (string, error) {
	return lp.blobSrv.url + "/" + strings.TrimPrefix(key, "/"), nil
}

func (lp *LocalProvider) DeleteSnapshotObject(_ context.Context, key string) error {
	lp.mu.Lock()
	delete(lp.blobs, strings.TrimPrefix(key, "/"))
	lp.mu.Unlock()
	return nil
}

func (lp *LocalProvider) postHook(ctx context.Context, hookURL string, body []byte) error {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hookURL, r)
	if err != nil {
		return err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := lp.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("hook %s returned %d: %s", hookURL, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (lp *LocalProvider) handleBlob(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/")
	switch r.Method {
	case http.MethodPut:
		const maxBlobBytes = 256 << 20
		data, err := io.ReadAll(io.LimitReader(r.Body, maxBlobBytes+1))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(data) > maxBlobBytes {
			http.Error(w, "snapshot too large", http.StatusRequestEntityTooLarge)
			return
		}
		lp.mu.Lock()
		lp.blobs[key] = data
		lp.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		lp.mu.RLock()
		data, ok := lp.blobs[key]
		lp.mu.RUnlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/zstd")
		_, _ = w.Write(data)
	case http.MethodDelete:
		lp.mu.Lock()
		delete(lp.blobs, key)
		lp.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, errors.New("method not allowed").Error(), http.StatusMethodNotAllowed)
	}
}
