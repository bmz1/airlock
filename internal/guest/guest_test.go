package guest_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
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

	fm, err := guest.NewFSManager(ws)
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

func TestProcessManagerAsyncKillAndSubscribe(t *testing.T) {
	ws := t.TempDir()
	pm := guest.NewProcessManager(ws, "")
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
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out waiting for async command to complete")
}

func TestGitManagerFlagInjectionAndEmptyRepoStatus(t *testing.T) {
	ws := t.TempDir()
	gm := guest.NewGitManager(ws, "")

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
		{name: "invalid uppercase mode fails closed", spec: protocol.MountSpec{Alias: "d", Bucket: "b", Mode: "RO"}, wantErr: true},
		{name: "traversal alias", spec: protocol.MountSpec{Alias: "../etc", Bucket: "b"}, wantErr: true},
		{name: "path escape", spec: protocol.MountSpec{Alias: "d", Bucket: "b", Path: "/etc"}, wantErr: true},
		{name: "flag injection bucket", spec: protocol.MountSpec{Alias: "d", Bucket: "--allow-delete"}, wantErr: true},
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

func TestServerFailsClosedWithoutSecret(t *testing.T) {
	srv, err := guest.NewServer(guest.Config{WorkspaceDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/fs/list", nil)
	srv.DataHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when daemonSecret is unset, got %d", rec.Code)
	}
}
