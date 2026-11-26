package guest_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bmz1/airlock/internal/guest"
	"github.com/bmz1/airlock/internal/protocol"
)

func TestFSManagerConfinementAndTarSafety(t *testing.T) {
	ws := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	fm, err := guest.NewFSManager(ws, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fm.Close() })

	// Reject relative traversal and arbitrary absolute paths.
	for _, bad := range []string{"../secret.txt", "../../etc/passwd", outside, "/etc/passwd"} {
		if _, err := fm.ReadFile(protocol.FileReadRequest{Path: bad}); err == nil {
			t.Errorf("ReadFile(%q): expected confinement error, got nil", bad)
		}
		if _, err := fm.WriteJSONFiles(protocol.FileWriteJSONRequest{
			Files: []protocol.FileWriteItem{{Path: bad, Content: "x"}},
		}); err == nil {
			t.Errorf("WriteJSONFiles(%q): expected confinement error, got nil", bad)
		}
	}

	// Reject symlink pointing outside workspace even if pre-existing on disk.
	if err := os.Symlink(outside, filepath.Join(ws, "escape-link")); err != nil {
		t.Fatal(err)
	}
	if _, err := fm.ReadFile(protocol.FileReadRequest{Path: "escape-link"}); err == nil {
		t.Error("expected os.Root to block reading through external symlink")
	}

	// Reject tar-slip archive entry.
	var slipBuf bytes.Buffer
	gz := gzip.NewWriter(&slipBuf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "../escaped.txt", Mode: 0o644, Size: 3})
	_, _ = tw.Write([]byte("bad"))
	_ = tw.Close()
	_ = gz.Close()
	if _, err := fm.WriteTarGz(&slipBuf, ""); err == nil {
		t.Error("expected tar-slip extraction to fail")
	}

	// Reject absolute symlink inside tarball.
	var symBuf bytes.Buffer
	gz2 := gzip.NewWriter(&symBuf)
	tw2 := tar.NewWriter(gz2)
	_ = tw2.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	_ = tw2.Close()
	_ = gz2.Close()
	if _, err := fm.WriteTarGz(&symBuf, ""); err == nil {
		t.Error("expected absolute symlink in tar to fail")
	}
}

func TestSnapshotUploadBlocksSymlinkEscape(t *testing.T) {
	ws := t.TempDir()
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "shadow"), []byte("root-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(ws, "escape")); err != nil {
		t.Fatal(err)
	}

	fm, err := guest.NewFSManager(ws, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fm.Close() })

	uploadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(uploadSrv.Close)

	sm := guest.NewSnapshotManager(fm)
	if _, err := sm.Upload(t.Context(), uploadSrv.URL+"/snap", "escape"); err == nil {
		t.Fatal("expected SnapshotManager.Upload to block intermediate symlink subpath escape")
	}
	if _, err := sm.Upload(t.Context(), uploadSrv.URL+"/snap", ""); err == nil {
		t.Fatal("expected SnapshotManager.Upload to reject absolute/escaping symlink inside workspace")
	}
}

func TestProcessManagerAsyncKillSubscribeAndLongLine(t *testing.T) {
	ws := t.TempDir()
	fm, err := guest.NewFSManager(ws, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fm.Close() })

	pm := guest.NewProcessManager(fm, "")
	t.Cleanup(pm.KillAll)

	// 1. Async non-detached (Wait:false, Detached:false) must survive caller context cancel.
	reqCtx, reqCancel := context.WithCancel(t.Context())
	info, err := pm.Run(reqCtx, protocol.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", "sleep 0.1; echo async-ok"},
		Wait:    false,
	})
	reqCancel() // Simulates net/http cancelling request context after response returns.
	if err != nil {
		t.Fatalf("async run: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	completed := false
	for time.Now().Before(deadline) {
		cur, ok := pm.Get(info.ID)
		if !ok {
			t.Fatal("command disappeared")
		}
		if cur.Status != protocol.CommandStatusRunning {
			if cur.Status != protocol.CommandStatusCompleted || strings.TrimSpace(cur.Stdout) != "async-ok" {
				t.Fatalf("expected async-ok completed, got %+v", cur)
			}
			// Calling Kill on an already-completed command must NOT corrupt status.
			if err := pm.Kill(info.ID); err != nil {
				t.Fatalf("kill completed: %v", err)
			}
			afterKill, _ := pm.Get(info.ID)
			if afterKill.Status != protocol.CommandStatusCompleted {
				t.Fatalf("kill corrupted completed status: %s", afterKill.Status)
			}
			// Subscribe on completed command returns history + nil channel immediately (no hang).
			hist, ch, unsub, ok := pm.Subscribe(info.ID)
			unsub()
			if !ok || ch != nil || len(hist) == 0 {
				t.Fatalf("expected completed subscribe history, ok=%v ch=%v len=%d", ok, ch, len(hist))
			}
			completed = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !completed {
		t.Fatal("timed out waiting for async command to complete")
	}

	// 2. Bounded streamPipe handles >32 KiB newline-free output in chunks without OOM.
	longRes, err := pm.Run(t.Context(), protocol.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", "head -c 40000 /dev/zero | tr '\\0' 'A'"},
		Wait:    true,
	})
	if err != nil {
		t.Fatalf("long newline-free command: %v", err)
	}
	if len(longRes.Stdout) != 40000 {
		t.Fatalf("expected 40000 bytes of newline-free stdout, got %d", len(longRes.Stdout))
	}
}

func TestGitManagerFlagInjectionHooksDisabledAndEmptyRepoStatus(t *testing.T) {
	ws := t.TempDir()
	fm, err := guest.NewFSManager(ws, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fm.Close() })

	gm := guest.NewGitManager(fm, "")

	if _, err := gm.Clone(t.Context(), protocol.GitCloneRequest{
		URL: "--upload-pack=touch /tmp/pwned",
	}); err == nil {
		t.Error("expected leading-dash URL to be rejected")
	}
	if _, err := gm.Push(t.Context(), protocol.GitPushRequest{
		Remote: "--receive-pack=evil",
	}); err == nil {
		t.Error("expected leading-dash remote to be rejected")
	}

	// Empty git repo with no commits should return clean status without failing rev-parse HEAD.
	emptyRepo := filepath.Join(ws, "empty")
	if err := os.MkdirAll(emptyRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "git", "init")
	cmd.Dir = emptyRepo
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, string(out))
	}
	st, err := gm.Status(t.Context(), "empty")
	if err != nil {
		t.Fatalf("empty repo status failed: %v", err)
	}
	if !st.Clean || st.Head != "" {
		t.Fatalf("expected clean empty repo with empty Head, got %+v", st)
	}

	// Install a hostile pre-commit hook that always fails; GitManager must disable repo hooks.
	hookPath := filepath.Join(emptyRepo, ".git", "hooks", "pre-commit")
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\necho HOOK_EXECUTED >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyRepo, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := gm.Commit(t.Context(), protocol.GitCommitRequest{
		Dir:     "empty",
		Message: "commit without running repo hooks",
	}); err != nil {
		t.Fatalf("expected git commit to bypass repo hooks, got error: %v", err)
	}
}

func TestValidateMountSpec(t *testing.T) {
	base := "/mnt/s3"
	tests := []struct {
		name    string
		spec    protocol.MountSpec
		wantErr bool
	}{
		{name: "valid ro default", spec: protocol.MountSpec{Alias: "data", Bucket: "my-bucket"}},
		{name: "valid rw", spec: protocol.MountSpec{Alias: "out_1", Bucket: "my-bucket", Mode: "rw", Prefix: "a/b"}},
		{name: "invalid uppercase mode fails closed", spec: protocol.MountSpec{Alias: "d", Bucket: "my-bucket", Mode: "RO"}, wantErr: true},
		{name: "traversal alias", spec: protocol.MountSpec{Alias: "../etc", Bucket: "my-bucket"}, wantErr: true},
		{name: "path escape", spec: protocol.MountSpec{Alias: "d", Bucket: "my-bucket", Path: "/etc"}, wantErr: true},
		{name: "flag injection bucket", spec: protocol.MountSpec{Alias: "d", Bucket: "--allow-delete"}, wantErr: true},
		{name: "wildcard prefix asterisk", spec: protocol.MountSpec{Alias: "d", Bucket: "my-bucket", Prefix: "team-a*"}, wantErr: true},
		{name: "wildcard prefix question", spec: protocol.MountSpec{Alias: "d", Bucket: "my-bucket", Prefix: "team-?"}, wantErr: true},
		{name: "policy variable prefix", spec: protocol.MountSpec{Alias: "d", Bucket: "my-bucket", Prefix: "${aws:username}"}, wantErr: true},
		{name: "dotdot prefix traversal", spec: protocol.MountSpec{Alias: "d", Bucket: "my-bucket", Prefix: "a/../b"}, wantErr: true},
		{name: "invalid uppercase bucket", spec: protocol.MountSpec{Alias: "d", Bucket: "My-Bucket"}, wantErr: true},
		{name: "bucket with dotdot", spec: protocol.MountSpec{Alias: "d", Bucket: "my..bucket"}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := guest.ValidateMountSpec(base, tc.spec)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateMountSpec(%+v) err=%v, wantErr=%v", tc.spec, err, tc.wantErr)
			}
		})
	}
}

func TestServerFailsClosedWithoutSecretAndSealsRunHook(t *testing.T) {
	srv, err := guest.NewServer(guest.Config{WorkspaceDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })

	// 1. Data handler fails closed before /run initializes daemonSecret.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/fs/list", nil)
	srv.DataHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when daemonSecret is unset, got %d", rec.Code)
	}

	// 2. /run rejects empty daemonSecret.
	recEmpty := httptest.NewRecorder()
	reqEmpty := httptest.NewRequest(http.MethodPost, "/aws/lambda-microvms/runtime/v1/run", strings.NewReader(`{"sandboxId":"sbx_1"}`))
	srv.HookHandler().ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for /run without daemonSecret, got %d", recEmpty.Code)
	}

	// 3. First valid /run succeeds and seals the hook.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "/aws/lambda-microvms/runtime/v1/run",
		strings.NewReader(`{"sandboxId":"sbx_1","daemonSecret":"initial-secret"}`))
	srv.HookHandler().ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 for first /run, got %d (%s)", rec1.Code, rec1.Body.String())
	}

	// 4. Second /run attempt to overwrite daemonSecret must be rejected with 409 Conflict.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/aws/lambda-microvms/runtime/v1/run",
		strings.NewReader(`{"sandboxId":"sbx_1","daemonSecret":"attacker-secret"}`))
	srv.HookHandler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate /run, got %d", rec2.Code)
	}

	// 5. Original secret still authenticates; attacker secret is rejected.
	recAuthOK := httptest.NewRecorder()
	reqAuthOK := httptest.NewRequest(http.MethodGet, "/fs/list", nil)
	reqAuthOK.Header.Set(protocol.HeaderDaemonSecret, "initial-secret")
	srv.DataHandler().ServeHTTP(recAuthOK, reqAuthOK)
	if recAuthOK.Code != http.StatusOK {
		t.Fatalf("expected 200 with original secret, got %d", recAuthOK.Code)
	}

	recAuthBad := httptest.NewRecorder()
	reqAuthBad := httptest.NewRequest(http.MethodGet, "/fs/list", nil)
	reqAuthBad.Header.Set(protocol.HeaderDaemonSecret, "attacker-secret")
	srv.DataHandler().ServeHTTP(recAuthBad, reqAuthBad)
	if recAuthBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with attacker secret, got %d", recAuthBad.Code)
	}
}
