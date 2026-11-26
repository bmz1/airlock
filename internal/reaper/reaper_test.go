package reaper_test

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/reaper"
	"github.com/bmz1/airlock/internal/store"
)

type fakeLister struct {
	mu        sync.Mutex
	sandboxes []store.Sandbox
}

func (f *fakeLister) ListSandboxes(_ context.Context, _ store.SandboxStatus) ([]store.Sandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.Sandbox, len(f.sandboxes))
	copy(out, f.sandboxes)
	return out, nil
}

type fakeLifecycle struct {
	mu         sync.Mutex
	suspended  []string
	archived   []string
	terminated []string
}

func (f *fakeLifecycle) SuspendSandbox(_ context.Context, id string) (core.SandboxView, error) {
	f.mu.Lock()
	f.suspended = append(f.suspended, id)
	f.mu.Unlock()
	return core.SandboxView{}, nil
}

func (f *fakeLifecycle) ArchiveSandbox(_ context.Context, id string) (core.SandboxView, error) {
	f.mu.Lock()
	f.archived = append(f.archived, id)
	f.mu.Unlock()
	return core.SandboxView{}, nil
}

func (f *fakeLifecycle) TerminateSandbox(_ context.Context, id string) error {
	f.mu.Lock()
	f.terminated = append(f.terminated, id)
	f.mu.Unlock()
	return nil
}

func TestReaperIdleSuspendAnd8HourRollover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now().UTC()

		lister := &fakeLister{
			sandboxes: []store.Sandbox{
				{
					ID:               "idle-box",
					Status:           store.SandboxStatusRunning,
					Persistent:       true,
					IdleTimeoutSec:   60,
					MaxDurationSec:   28800,
					SessionStartedAt: new(start),
					LastActivityAt:   start,
				},
				{
					ID:               "rollover-persistent",
					Status:           store.SandboxStatusSuspended,
					Persistent:       true,
					IdleTimeoutSec:   600,
					MaxDurationSec:   3600, // 1h max -> rollover triggers at 45m
					SessionStartedAt: new(start),
					LastActivityAt:   start,
				},
				{
					ID:               "rollover-ephemeral",
					Status:           store.SandboxStatusRunning,
					Persistent:       false,
					IdleTimeoutSec:   3600,
					MaxDurationSec:   3600,
					SessionStartedAt: new(start),
					LastActivityAt:   start,
				},
			},
		}
		mgr := &fakeLifecycle{}
		rp := reaper.New(lister, mgr, 30*time.Second, nil)

		ctx, cancel := context.WithCancel(t.Context())
		go rp.Run(ctx)

		// Advance fake clock 90 seconds: only idle-box should be suspended.
		time.Sleep(90 * time.Second)
		synctest.Wait()

		mgr.mu.Lock()
		gotSuspended := len(mgr.suspended)
		gotArchived := len(mgr.archived)
		mgr.mu.Unlock()
		if gotSuspended == 0 {
			t.Fatal("expected idle-box to be auto-suspended after 90s")
		}
		if gotArchived != 0 {
			t.Fatalf("did not expect rollover archive at 90s, got %d", gotArchived)
		}

		// Advance fake clock to 46 minutes (within 15m rollover lead of 1h maxDuration).
		time.Sleep(45 * time.Minute)
		synctest.Wait()

		cancel()
		synctest.Wait()

		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		if len(mgr.archived) == 0 {
			t.Fatal("expected persistent sandbox to be archived before max duration")
		}
		if len(mgr.terminated) == 0 {
			t.Fatal("expected ephemeral sandbox to be terminated before max duration")
		}
	})
}
