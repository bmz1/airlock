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
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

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

	// Reject reading a FIFO (named pipe) so ReadFile cannot hang indefinitely.
	fifoPath := filepath.Join(ws, "hang.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fm.ReadFile(protocol.FileReadRequest{Path: "hang.fifo"}); err == nil {
		t.Error("expected ReadFile on FIFO to be rejected")
	}
}

func TestSnapshotUploadBlocksSymlinkEscape(t *testing.T) {
	ws := t.TempDir()
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "shadow"), []byte("root-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "safe.txt"), []byte("ok"), 0o644); err != nil {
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

	var uploaded bytes.Buffer
	uploadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploaded.Reset()
		_, _ = io.Copy(&uploaded, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(uploadSrv.Close)

	sm := guest.NewSnapshotManager(fm)
	// Subpath pointing through an escaping symlink MUST fail.
	if _, err := sm.Upload(t.Context(), uploadSrv.URL+"/snap", "escape"); err == nil {
		t.Fatal("expected SnapshotManager.Upload to block intermediate symlink subpath escape")
	}
	// Root snapshot safely skips external symlinks (e.g. Python .venv) while archiving regular files.
	if _, err := sm.Upload(t.Context(), uploadSrv.URL+"/snap", ""); err != nil {
		t.Fatalf("expected root SnapshotManager.Upload to succeed skipping external symlink, got: %v", err)
	}
	dec, err := zstd.NewReader(bytes.NewReader(uploaded.Bytes()))
	if err != nil {
		t.Fatalf("zstd decode: %v", err)
	}
	defer dec.Close()
	tr := tar.NewReader(dec)
	foundSafe := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		if hdr.Name == "escape" || strings.Contains(hdr.Name, "shadow") {
			t.Fatalf("external symlink or target leaked into snapshot: %q", hdr.Name)
		}
		if hdr.Name == "safe.txt" {
			foundSafe = true
		}
	}
	if !foundSafe {
		t.Fatal("expected safe.txt in snapshot archive")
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

func TestCommandGroupReleasedAfterLeaderExit(t *testing.T) {
	ws := t.TempDir()
	fm, err := guest.NewFSManager(ws, "")
	if err != nil {
		t.Fatal(err)
	}
	defer fm.Close()
	pm := guest.NewProcessManager(fm, "")
	defer pm.KillAll()
	// Hold a FIFO open in a descendant beyond the shell leader's lifetime.
	fifo := filepath.Join(ws, "held")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	result, err := pm.Run(t.Context(), protocol.ExecRequest{Command: "sh", Args: []string{"-c", "exec 3>held; sleep 30 & echo ready >&3"}, Wait: true})
	if err != nil || result.Status != protocol.CommandStatusCompleted {
		t.Fatalf("shell: %+v %v", result, err)
	}
	// Read directly from the nonblocking FIFO because Darwin pipes do not support SetReadDeadline.
	fd := int(reader.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	var data []byte
	var buf [32]byte
	deadline := time.Now().Add(2 * time.Second)
	for {
		n, err := syscall.Read(fd, buf[:])
		if err == syscall.EAGAIN && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatalf("descendant kept FIFO open: %v", err)
		}
		if n == 0 {
			break
		}
		data = append(data, buf[:n]...)
	}
	if string(data) != "ready\n" {
		t.Fatalf("FIFO contents: %q", data)
	}
}

func TestValidateMountSpec(t *testing.T) {
	base := "/mnt/s3"
	tests := []struct {
		name    string
		spec    protocol.MountSpec
		wantErr bool
	}{
		{name: "valid ro default", spec: protocol.MountSpec{Alias: "data", FileSystemID: "fs-0123456789abcdef0"}},
		{name: "valid rw with ap and subpath", spec: protocol.MountSpec{Alias: "out_1", FileSystemID: "fs-0123456789abcdef0", AccessPointID: "fsap-0123456789abcdef0", Mode: "rw", Subpath: "a/b", Region: "us-east-1"}},
		{name: "invalid uppercase mode fails closed", spec: protocol.MountSpec{Alias: "d", FileSystemID: "fs-0123456789abcdef0", Mode: "RO"}, wantErr: true},
		{name: "traversal alias", spec: protocol.MountSpec{Alias: "../etc", FileSystemID: "fs-0123456789abcdef0"}, wantErr: true},
		{name: "nested destination", spec: protocol.MountSpec{Alias: "d", FileSystemID: "fs-0123456789abcdef0", Path: "/mnt/s3/parent/child"}, wantErr: true},
		{name: "path escape", spec: protocol.MountSpec{Alias: "d", FileSystemID: "fs-0123456789abcdef0", Path: "/etc"}, wantErr: true},
		{name: "invalid fs id", spec: protocol.MountSpec{Alias: "d", FileSystemID: "my-bucket"}, wantErr: true},
		{name: "flag injection fs id", spec: protocol.MountSpec{Alias: "d", FileSystemID: "--bind"}, wantErr: true},
		{name: "invalid access point", spec: protocol.MountSpec{Alias: "d", FileSystemID: "fs-0123456789abcdef0", AccessPointID: "fsap-bad*"}, wantErr: true},
		{name: "comma option injection subpath", spec: protocol.MountSpec{Alias: "d", FileSystemID: "fs-0123456789abcdef0", Subpath: "a,rw"}, wantErr: true},
		{name: "dotdot subpath traversal", spec: protocol.MountSpec{Alias: "d", FileSystemID: "fs-0123456789abcdef0", Subpath: "a/../b"}, wantErr: true},
		{name: "comma option injection region", spec: protocol.MountSpec{Alias: "d", FileSystemID: "fs-0123456789abcdef0", Region: "us-east-1,rw"}, wantErr: true},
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

func TestRunHookMountFailureRemainsRetryableAndGated(t *testing.T) {
	srv, err := guest.NewServer(guest.Config{WorkspaceDir: t.TempDir(), BaseMountDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })

	// 1. /run with an invalid mount spec fails (500) and MUST NOT seal /run or enable :8080.
	recFail := httptest.NewRecorder()
	reqFail := httptest.NewRequest(http.MethodPost, "/aws/lambda-microvms/runtime/v1/run",
		strings.NewReader(`{"sandboxId":"sbx_1","daemonSecret":"s1","mounts":[{"spec":{"alias":"bad","fileSystemId":"invalid-id"}}]}`))
	srv.HookHandler().ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on failed initial mount, got %d", recFail.Code)
	}

	// :8080 must still reject requests with 401 because mounts did not succeed.
	recData := httptest.NewRecorder()
	reqData := httptest.NewRequest(http.MethodGet, "/fs/list", nil)
	reqData.Header.Set(protocol.HeaderDaemonSecret, "s1")
	srv.DataHandler().ServeHTTP(recData, reqData)
	if recData.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 while /run is unsealed after mount failure, got %d", recData.Code)
	}

	// 2. Retry /run with valid payload succeeds (200) and seals /run.
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "/aws/lambda-microvms/runtime/v1/run",
		strings.NewReader(`{"sandboxId":"sbx_1","daemonSecret":"s1"}`))
	srv.HookHandler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on /run retry, got %d (%s)", recOK.Code, recOK.Body.String())
	}
}

func TestStagedWritesReplacePreExistingFIFOWithoutBlocking(t *testing.T) {
	ws := t.TempDir()
	fifoPath := filepath.Join(ws, "target.txt")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	fm, err := guest.NewFSManager(ws, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fm.Close() })

	// WriteJSONFiles must atomically replace the FIFO without hanging.
	if _, err := fm.WriteJSONFiles(protocol.FileWriteJSONRequest{
		Files: []protocol.FileWriteItem{{Path: "target.txt", Content: "replaced-json"}},
	}); err != nil {
		t.Fatalf("WriteJSONFiles over FIFO: %v", err)
	}
	got, err := fm.ReadFile(protocol.FileReadRequest{Path: "target.txt"})
	if err != nil || string(got) != "replaced-json" {
		t.Fatalf("ReadFile after JSON write = %q, %v", string(got), err)
	}

	// Re-create FIFO and verify WriteTarGz also replaces it without hanging.
	if err := os.Remove(fifoPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	content := "replaced-tar"
	_ = tw.WriteHeader(&tar.Header{Name: "target.txt", Mode: 0o644, Size: int64(len(content))})
	_, _ = tw.Write([]byte(content))
	_ = tw.Close()
	_ = gz.Close()

	if _, err := fm.WriteTarGz(&tarBuf, ""); err != nil {
		t.Fatalf("WriteTarGz over FIFO: %v", err)
	}
	got2, err := fm.ReadFile(protocol.FileReadRequest{Path: "target.txt"})
	if err != nil || string(got2) != "replaced-tar" {
		t.Fatalf("ReadFile after tar write = %q, %v", string(got2), err)
	}
}
