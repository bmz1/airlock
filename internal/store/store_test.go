package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/store"
)

func TestSQLiteStoreCRUDAndTouchActivity(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)

	sb := store.Sandbox{
		ID:             "sbx_1",
		Name:           "alpha",
		Image:          "base",
		Status:         store.SandboxStatusRunning,
		Persistent:     true,
		Ports:          []int{3000, 5173},
		Mounts:         []protocol.MountSpec{{Alias: "data", FileSystemID: "fs-0123456789abcdef0", Mode: "ro"}},
		Tags:           map[string]string{"env": "dev"},
		IdleTimeoutSec: 300,
		MaxDurationSec: 28800,
		LastActivityAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := st.CreateSandbox(ctx, sb); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// Suspend, then call TouchActivity — must NOT overwrite Status or Mounts!
	sb.Status = store.SandboxStatusSuspended
	if err := st.UpdateSandbox(ctx, sb); err != nil {
		t.Fatalf("UpdateSandbox: %v", err)
	}
	later := now.Add(5 * time.Minute)
	if err := st.TouchActivity(ctx, sb.ID, later); err != nil {
		t.Fatalf("TouchActivity: %v", err)
	}

	got, err := st.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatalf("GetSandbox: %v", err)
	}
	if got.Status != store.SandboxStatusSuspended {
		t.Fatalf("TouchActivity clobbered status: got %s", got.Status)
	}
	if len(got.Mounts) != 1 || got.Mounts[0].Alias != "data" {
		t.Fatalf("mounts lost: %+v", got.Mounts)
	}
	if !got.LastActivityAt.Equal(later) {
		t.Fatalf("LastActivityAt = %v, want %v", got.LastActivityAt, later)
	}

	if _, err := st.GetSandbox(ctx, "nonexistent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
