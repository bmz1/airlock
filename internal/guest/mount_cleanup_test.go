package guest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bmz1/airlock/internal/protocol"
)

func TestBusyUnmountRemainsRetryable(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	helper := filepath.Join(bin, "umount")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	m := NewMountManager(t.TempDir(), "")
	m.mounts["data"] = activeMount{info: protocol.MountInfo{Alias: "data", Path: filepath.Join(m.baseMountDir, "data")}}
	if err := m.UnmountAll(t.Context()); err == nil || len(m.List()) != 1 {
		t.Fatalf("busy unmount: %v, remaining %v", err, m.List())
	}
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := m.Unmount(t.Context(), "data"); err != nil || len(m.List()) != 0 {
		t.Fatalf("retry: %v, remaining %v", err, m.List())
	}
}
