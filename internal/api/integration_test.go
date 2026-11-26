package api_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bmz1/airlock/internal/api"
	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/mcpserver"
	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/provider"
	"github.com/bmz1/airlock/internal/proxy"
	"github.com/bmz1/airlock/internal/store"
)

type testHarness struct {
	srv    *httptest.Server
	client *http.Client
	svc    *core.SandboxService
	store  *store.SQLiteStore
	prov   *provider.LocalProvider
}

func newTestHarness(t *testing.T, auth api.AuthConfig) *testHarness {
	t.Helper()

	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("sqlite: %v", err)
	}
	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		_ = st.Close()
		t.Fatalf("local provider: %v", err)
	}
	lp.SetAllowPreview(true)

	svc := core.NewSandboxService(st, lp, core.ServiceConfig{
		PreviewBaseDomain: "preview.airlock.local",
		PreviewScheme:     "http",
	})
	restSrv := api.NewServerWithAuth(svc, auth, nil)
	mcpHandler := api.RequireAuth(auth, mcpserver.NewStreamableHandler(svc, nil))
	previewProxy := proxy.NewPreviewProxy(svc, "preview.airlock.local", nil)
	pathPreview := api.RequireAuth(auth, http.HandlerFunc(previewProxy.ServePathProxy))

	root := http.NewServeMux()
	root.Handle("/mcp", mcpHandler)
	root.Handle("/preview/{id}/{port}", pathPreview)
	root.Handle("/preview/{id}/{port}/{rest...}", pathPreview)
	root.Handle("/", restSrv.Routes())

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sbID, port, ok := previewProxy.MatchHost(r.Host); ok {
			api.RequireAuth(auth, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				previewProxy.ServeHostProxy(w, r, sbID, port)
			})).ServeHTTP(w, r)
			return
		}
		root.ServeHTTP(w, r)
	})

	srv := httptest.NewServer(handler)
	t.Cleanup(func() {
		srv.Close()
		lp.Close()
		_ = st.Close()
	})
	return &testHarness{
		srv:    srv,
		client: srv.Client(),
		svc:    svc,
		store:  st,
		prov:   lp,
	}
}

func TestEndToEndRESTLifecycleSnapshotsGitAndProxy(t *testing.T) {
	h := newTestHarness(t, api.AuthConfig{AllowUnauthenticated: true})

	// 1. Create a local git repo to test source.type="git" bootstrap + git status/commit.
	repoDir := filepath.Join(t.TempDir(), "origin-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustRun(t, repoDir, "git", "init")
	mustRun(t, repoDir, "git", "config", "user.email", "test@airlock.local")
	mustRun(t, repoDir, "git", "config", "user.name", "Airlock Test")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello from git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, repoDir, "git", "add", "README.md")
	mustRun(t, repoDir, "git", "commit", "-m", "initial")

	// Start preview backend first to bind a race-free ephemeral port.
	previewBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proxied:%s", r.URL.Path)
	}))
	t.Cleanup(previewBackend.Close)
	previewPort := previewBackend.Listener.Addr().(*net.TCPAddr).Port

	// 2. Create sandbox via REST API cloning the git repo and exposing previewPort.
	var created core.SandboxView
	doJSONReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes", core.CreateSandboxRequest{
		Name:  "e2e-sandbox",
		Ports: []int{previewPort},
		Source: &protocol.Source{
			Type: protocol.SourceTypeGit,
			URL:  repoDir,
		},
	}, http.StatusCreated, &created)

	if created.ID == "" || created.Status != store.SandboxStatusRunning {
		t.Fatalf("unexpected created sandbox: %+v", created)
	}
	if !strings.Contains(created.PreviewURLs[fmt.Sprintf("%d", previewPort)], fmt.Sprintf("%d-%s.preview.airlock.local", previewPort, created.ID)) {
		t.Fatalf("unexpected preview url: %+v", created.PreviewURLs)
	}

	// 3. Verify cloned file via Vercel-compatible session endpoint /v2/sandboxes/sessions/{id}/fs/read.
	readResp := doRawReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/sessions/"+created.ID+"/fs/read",
		"application/json", strings.NewReader(`{"path":"README.md"}`), http.StatusOK)
	if string(readResp) != "hello from git\n" {
		t.Fatalf("unexpected README content: %q", string(readResp))
	}

	// 4. Write files via Vercel-compatible gzipped tarball stream (/fs/write).
	tarBuf := buildTarGz(t, map[string]string{
		"app/hello.txt": "line1\nline2\nline3\n",
	})
	doRawReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/sessions/"+created.ID+"/fs/write",
		"application/gzip", tarBuf, http.StatusOK)

	// Read a 1-indexed line slice.
	sliced := doRawReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/"+created.ID+"/fs/read",
		"application/json", strings.NewReader(`{"path":"app/hello.txt","startLine":2,"endLine":2}`), http.StatusOK)
	if string(sliced) != "line2\n" {
		t.Fatalf("unexpected line slice: %q", string(sliced))
	}

	// 5. Verify Git status & commit through structured Git endpoints.
	var gitStatus protocol.GitStatusResponse
	doJSONReq(t, h.client, http.MethodGet, h.srv.URL+"/v2/sandboxes/"+created.ID+"/git/status", nil, http.StatusOK, &gitStatus)
	if gitStatus.Clean || len(gitStatus.Untracked) == 0 {
		t.Fatalf("expected untracked file in git status, got %+v", gitStatus)
	}

	var commitResp protocol.GitCommitResponse
	doJSONReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/"+created.ID+"/git/commit", protocol.GitCommitRequest{
		Message: "add hello.txt",
	}, http.StatusOK, &commitResp)
	if commitResp.CommitSHA == "" {
		t.Fatal("expected commit sha")
	}

	// 6. Execute a synchronous command and verify stdout/exitCode.
	var cmdOut protocol.CommandInfo
	doJSONReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/sessions/"+created.ID+"/cmd", protocol.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", "cat app/hello.txt | wc -l"},
		Wait:    true,
	}, http.StatusOK, &cmdOut)
	if cmdOut.ExitCode == nil || *cmdOut.ExitCode != 0 || strings.TrimSpace(cmdOut.Stdout) != "3" {
		t.Fatalf("unexpected cmd output: %+v", cmdOut)
	}

	// 7. Create a snapshot, fork a brand-new sandbox from it, then delete the snapshot.
	var snap store.Snapshot
	doJSONReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/"+created.ID+"/snapshot", map[string]string{"name": "v1"}, http.StatusCreated, &snap)
	if snap.ID == "" || snap.SizeBytes == 0 {
		t.Fatalf("invalid snapshot: %+v", snap)
	}

	var forked core.SandboxView
	doJSONReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes", core.CreateSandboxRequest{
		Name: "forked-from-snapshot",
		Source: &protocol.Source{
			Type:       protocol.SourceTypeSnapshot,
			SnapshotID: snap.ID,
		},
	}, http.StatusCreated, &forked)

	forkedFile := doRawReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/"+forked.ID+"/fs/read",
		"application/json", strings.NewReader(`{"path":"app/hello.txt"}`), http.StatusOK)
	if string(forkedFile) != "line1\nline2\nline3\n" {
		t.Fatalf("forked sandbox missing snapshot file: %q", string(forkedFile))
	}

	doJSONReq(t, h.client, http.MethodDelete, h.srv.URL+"/v2/snapshots/"+snap.ID, nil, http.StatusOK, nil)

	// 8. Test Suspend -> Archive (8h rollover) -> Transparent Rehydration!
	var suspended core.SandboxView
	doJSONReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/"+created.ID+"/suspend", nil, http.StatusOK, &suspended)
	if suspended.Status != store.SandboxStatusSuspended {
		t.Fatalf("expected suspended, got %s", suspended.Status)
	}

	var archived core.SandboxView
	doJSONReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/"+created.ID+"/archive", nil, http.StatusOK, &archived)
	if archived.Status != store.SandboxStatusArchived || archived.ArchiveS3Key == "" {
		t.Fatalf("expected archived sandbox with s3 key, got %+v", archived)
	}

	rehydratedFile := doRawReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes/"+created.ID+"/fs/read",
		"application/json", strings.NewReader(`{"path":"app/hello.txt"}`), http.StatusOK)
	if string(rehydratedFile) != "line1\nline2\nline3\n" {
		t.Fatalf("rehydrated sandbox missing file: %q", string(rehydratedFile))
	}

	// 9. Verify Host-based preview proxy routing.
	proxyReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.srv.URL+"/hello-preview", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyReq.Host = fmt.Sprintf("%d-%s.preview.airlock.local", previewPort, created.ID)
	proxyResp, err := h.client.Do(proxyReq)
	if err != nil {
		t.Fatalf("preview proxy request: %v", err)
	}
	proxyBody, err := io.ReadAll(proxyResp.Body)
	proxyResp.Body.Close()
	if err != nil {
		t.Fatalf("read preview response: %v", err)
	}
	if proxyResp.StatusCode != http.StatusOK || string(proxyBody) != "proxied:/hello-preview" {
		t.Fatalf("unexpected preview proxy response (%d): %q", proxyResp.StatusCode, string(proxyBody))
	}

	// 10. Verify SSRF guard blocks loopback tarball URLs with 403 Forbidden.
	doJSONReq(t, h.client, http.MethodPost, h.srv.URL+"/v2/sandboxes", core.CreateSandboxRequest{
		Source: &protocol.Source{
			Type: protocol.SourceTypeTarball,
			URL:  previewBackend.URL + "/archive.tar.gz",
		},
	}, http.StatusForbidden, nil)
}

func TestBearerAuthCoversRESTMCPAndPreview(t *testing.T) {
	h := newTestHarness(t, api.AuthConfig{APIKey: "secret-token"})

	for _, path := range []string{"/v2/sandboxes", "/mcp", "/preview/sbx_1/3000/"} {
		resp, err := h.client.Get(h.srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s without auth = %d, want 401", path, resp.StatusCode)
		}
	}

	// Verify RequireBearer fails closed when apiKey is empty (no silent auth bypass).
	closed := api.RequireBearer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	closed.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/sandboxes", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("RequireBearer(\"\") = %d, want 401 fail-closed", rec.Code)
	}
}

func TestHostAndOriginGuardBlocksDNSRebindingAndCrossOrigin(t *testing.T) {
	guarded := api.HostAndOriginGuard([]string{"127.0.0.1", "localhost"}, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Allowed host succeeds.
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8088/v2/sandboxes", nil)
	guarded.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("allowed host = %d, want 200", recOK.Code)
	}

	// 2. DNS rebinding host is rejected with 403.
	recRebind := httptest.NewRecorder()
	reqRebind := httptest.NewRequest(http.MethodPost, "http://evil-rebind.example:8088/v2/sandboxes", nil)
	guarded.ServeHTTP(recRebind, reqRebind)
	if recRebind.Code != http.StatusForbidden {
		t.Fatalf("rebind host = %d, want 403", recRebind.Code)
	}

	// 3. Cross-origin browser POST is rejected with 403.
	recCSRF := httptest.NewRecorder()
	reqCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8088/v2/sandboxes", nil)
	reqCSRF.Header.Set("Origin", "https://evil.example")
	reqCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	guarded.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", recCSRF.Code)
	}
}

func TestMultiTenantIsolationOverHTTP(t *testing.T) {
	h := newTestHarness(t, api.AuthConfig{
		TenantKeys: map[string]string{
			"token-a": "tenant-a",
			"token-b": "tenant-b",
		},
	})

	reqA, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.srv.URL+"/v2/sandboxes", strings.NewReader(`{"name":"a-box"}`))
	if err != nil {
		t.Fatal(err)
	}
	reqA.Header.Set("Authorization", "Bearer token-a")
	reqA.Header.Set("Content-Type", "application/json")
	respA, err := h.client.Do(reqA)
	if err != nil {
		t.Fatal(err)
	}
	var created core.SandboxView
	if err := json.NewDecoder(respA.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	respA.Body.Close()
	if respA.StatusCode != http.StatusCreated {
		t.Fatalf("tenant A create = %d, want 201", respA.StatusCode)
	}

	// Tenant B cannot GET tenant A's sandbox (returns 404).
	reqB, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.srv.URL+"/v2/sandboxes/"+created.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	reqB.Header.Set("Authorization", "Bearer token-b")
	respB, err := h.client.Do(reqB)
	if err != nil {
		t.Fatal(err)
	}
	respB.Body.Close()
	if respB.StatusCode != http.StatusNotFound {
		t.Fatalf("tenant B GET tenant A sandbox = %d, want 404", respB.StatusCode)
	}
}

func TestLocalProviderPreviewDisabledByDefault(t *testing.T) {
	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)

	if _, _, err := lp.PreviewEndpoint(t.Context(), "vm", "", 6379); err == nil {
		t.Fatal("expected LocalProvider.PreviewEndpoint to fail closed by default")
	}
}

func TestMCPStreamableHTTPEndToEnd(t *testing.T) {
	h := newTestHarness(t, api.AuthConfig{AllowUnauthenticated: true})
	ctx := t.Context()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   h.srv.URL + "/mcp",
		HTTPClient: h.client,
	}, nil)
	if err != nil {
		t.Fatalf("mcp connect: %v", err)
	}
	defer session.Close()

	toolsRes, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	if len(toolsRes.Tools) != 11 {
		t.Fatalf("expected 11 MCP tools, got %d", len(toolsRes.Tools))
	}

	createRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_create",
		Arguments: map[string]any{"name": "mcp-agent-box"},
	})
	if err != nil || createRes.IsError {
		t.Fatalf("sandbox_create failed: err=%v res=%+v", err, createRes)
	}
	sbID := extractStructuredField(t, createRes, "id")
	if sbID == "" {
		t.Fatalf("missing sandbox id in MCP response: %+v", createRes.StructuredContent)
	}

	writeRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_write_file",
		Arguments: map[string]any{
			"sandbox_id": sbID,
			"files": []map[string]any{
				{"path": "run.sh", "content": "echo 'mcp-works-42'\n"},
			},
		},
	})
	if err != nil || writeRes.IsError {
		t.Fatalf("sandbox_write_file failed: err=%v res=%+v", err, writeRes)
	}

	execRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_exec",
		Arguments: map[string]any{
			"sandbox_id": sbID,
			"command":    "sh",
			"args":       []string{"run.sh"},
		},
	})
	if err != nil || execRes.IsError {
		t.Fatalf("sandbox_exec failed: err=%v res=%+v", err, execRes)
	}
	stdout := extractStructuredField(t, execRes, "stdout")
	if strings.TrimSpace(stdout) != "mcp-works-42" {
		t.Fatalf("unexpected MCP exec stdout: %q", stdout)
	}

	termRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_lifecycle",
		Arguments: map[string]any{
			"sandbox_id": sbID,
			"action":     "terminate",
		},
	})
	if err != nil || termRes.IsError {
		t.Fatalf("sandbox_lifecycle terminate failed: err=%v res=%+v", err, termRes)
	}
}

func extractStructuredField(t *testing.T, res *mcp.CallToolResult, key string) string {
	t.Helper()
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured content: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal structured content: %v", err)
	}
	v, _ := m[key].(string)
	return v
}

func doJSONReq(t *testing.T, client *http.Client, method, url string, in any, wantStatus int, out any) {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	raw := doRawReq(t, client, method, url, "application/json", body, wantStatus)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s %s (%s): %v", method, url, string(raw), err)
		}
	}
}

func doRawReq(t *testing.T, client *http.Client, method, url, contentType string, body io.Reader, wantStatus int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, url, err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s: got status %d, want %d; body=%s", method, url, resp.StatusCode, wantStatus, string(raw))
	}
	return raw
}

func buildTarGz(t *testing.T, files map[string]string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func mustRun(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, string(out))
	}
}
