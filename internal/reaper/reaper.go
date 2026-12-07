package reaper

import (
	"context"
	"log/slog"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/store"
)

const (
	rolloverLeadTime = 15 * time.Minute
	sweepConcurrency = 8
)

// SandboxLister lists sandboxes for lifecycle sweeps.
type SandboxLister interface {
	ListSandboxes(ctx context.Context, status store.SandboxStatus) ([]store.Sandbox, error)
}

// LifecycleManager performs idle-suspend, archive, and terminate transitions.
type LifecycleManager interface {
	RetryArchive(ctx context.Context, id string) error
	SuspendSandbox(ctx context.Context, id string) (core.SandboxView, error)
	ArchiveSandbox(ctx context.Context, id string) (core.SandboxView, error)
	TerminateSandbox(ctx context.Context, id string) error
}

// Reaper periodically auto-suspends idle sandboxes and archives persistent sandboxes
// approaching AWS Lambda MicroVMs' 8-hour (28,800s) hard lifetime cap.
type Reaper struct {
	lister   SandboxLister
	manager  LifecycleManager
	interval time.Duration
	logger   *slog.Logger
}

// New constructs a Reaper with the given sweep interval.
func New(lister SandboxLister, manager LifecycleManager, interval time.Duration, logger *slog.Logger) *Reaper {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Reaper{
		lister:   lister,
		manager:  manager,
		interval: interval,
		logger:   logger,
	}
}

// Run loops until ctx is cancelled.
func (r *Reaper) Run(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.Sweep(ctx)
		}
	}
}

// Sweep executes a single bounded-concurrency lifecycle pass.
func (r *Reaper) Sweep(ctx context.Context) {
	now := time.Now().UTC()
	sandboxes, err := r.lister.ListSandboxes(ctx, "")
	if err != nil {
		r.logger.Error("reaper list sandboxes failed", "err", err)
		return
	}

	var g errgroup.Group
	g.SetLimit(sweepConcurrency)

	for _, sb := range sandboxes {
		if sb.Status == store.SandboxStatusArchiving || sb.Status == store.SandboxStatusTerminating || (sb.Status == store.SandboxStatusFailed && sb.ProviderID != "") {
			g.Go(func() error {
				var err error
				if sb.Status == store.SandboxStatusArchiving {
					err = r.manager.RetryArchive(ctx, sb.ID)
				} else {
					err = r.manager.TerminateSandbox(ctx, sb.ID)
				}
				if err != nil {
					r.logger.Error("retry sandbox cleanup failed", "sandboxId", sb.ID, "err", err)
				}
				return nil
			})
			continue
		}
		if sb.Status != store.SandboxStatusRunning && sb.Status != store.SandboxStatusSuspended {
			continue
		}

		// 1. Check 8-hour AWS Lambda MicroVM hard lifetime rollover / ephemeral expiry.
		if sb.SessionStartedAt != nil && sb.MaxDurationSec > 0 {
			maxDur := time.Duration(sb.MaxDurationSec) * time.Second
			hardDeadline := sb.SessionStartedAt.Add(maxDur)
			if sb.Persistent {
				// Clamp lead time so short maxDurationSec sandboxes don't archive immediately.
				lead := min(rolloverLeadTime, maxDur/4)
				if now.Add(lead).After(hardDeadline) {
					g.Go(func() error {
						r.logger.Info("archiving persistent sandbox before AWS max duration", "sandboxId", sb.ID)
						if _, err := r.manager.ArchiveSandbox(ctx, sb.ID); err != nil {
							r.logger.Error("rollover archive failed", "sandboxId", sb.ID, "err", err)
						}
						return nil
					})
					continue
				}
			} else if now.After(hardDeadline) {
				g.Go(func() error {
					r.logger.Info("terminating ephemeral sandbox at max duration", "sandboxId", sb.ID)
					if err := r.manager.TerminateSandbox(ctx, sb.ID); err != nil {
						r.logger.Error("ephemeral terminate failed", "sandboxId", sb.ID, "err", err)
					}
					return nil
				})
				continue
			}
		}

		// 2. Auto-suspend idle running sandboxes to stop compute charges ($0 while suspended).
		if sb.Status == store.SandboxStatusRunning && sb.IdleTimeoutSec > 0 {
			idleLimit := sb.LastActivityAt.Add(time.Duration(sb.IdleTimeoutSec) * time.Second)
			if now.After(idleLimit) {
				g.Go(func() error {
					r.logger.Info("auto-suspending idle sandbox", "sandboxId", sb.ID)
					if _, err := r.manager.SuspendSandbox(ctx, sb.ID); err != nil {
						r.logger.Error("auto-suspend failed", "sandboxId", sb.ID, "err", err)
					}
					return nil
				})
			}
		}
	}

	_ = g.Wait()
}
