package core

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bmz1/airlock/internal/guest"
	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/provider"
	"github.com/bmz1/airlock/internal/store"
)

const (
	defaultImage          = "airlock-base-al2023"
	defaultIdleTimeoutSec = 600
	defaultMaxDurationSec = 28800 // AWS Lambda MicroVMs 8h cap
	maxExposedPorts       = 15    // Mirrors Vercel Sandbox limit
	maxTarballBytes       = 128 << 20
	rollbackTimeout       = 15 * time.Second
)

// SandboxStore defines the persistence operations required by SandboxService.
type SandboxStore interface {
	CreateSandbox(ctx context.Context, sb store.Sandbox) error
	GetSandbox(ctx context.Context, id string) (store.Sandbox, error)
	ListSandboxes(ctx context.Context, status store.SandboxStatus) ([]store.Sandbox, error)
	UpdateSandbox(ctx context.Context, sb store.Sandbox) error
	TouchActivity(ctx context.Context, id string, at time.Time) error
	DeleteSandbox(ctx context.Context, id string) error
	CountActiveSandboxes(ctx context.Context) (int, error)

	CreateSnapshot(ctx context.Context, snap store.Snapshot) error
	GetSnapshot(ctx context.Context, id string) (store.Snapshot, error)
	ListSnapshots(ctx context.Context) ([]store.Snapshot, error)
	DeleteSnapshot(ctx context.Context, id string) error
}

// CreateSandboxRequest creates a new sandbox (Vercel Sandbox v2 + Airlock extensions).
type CreateSandboxRequest struct {
	Name           string               `json:"name,omitempty"`
	Image          string               `json:"image,omitempty"`
	Persistent     *bool                `json:"persistent,omitempty"`
	Source         *protocol.Source     `json:"source,omitempty"`
	Mounts         []protocol.MountSpec `json:"mounts,omitempty"`
	Ports          []int                `json:"ports,omitempty"`
	IdleTimeoutSec int                  `json:"idleTimeoutSec,omitempty"`
	MaxDurationSec int                  `json:"maxDurationSec,omitempty"`
	Tags           map[string]string    `json:"tags,omitempty"`
}

// SandboxView enriches a persisted Sandbox with computed preview URLs (keyed by port string).
type SandboxView struct {
	store.Sandbox
	PreviewURLs map[string]string `json:"previewUrls,omitempty"`
}

// ServiceConfig configures SandboxService.
type ServiceConfig struct {
	PreviewBaseDomain  string // e.g. "preview.airlock.local"
	PreviewScheme      string // "https" or "http"
	DefaultImage       string
	AllowedImages      []string // Approved image ARNs/identifiers; defaults to [DefaultImage] (fail-closed)
	MaxActiveSandboxes int      // Optional global quota on active (creating/running/suspended/archiving or pending-cleanup) sandboxes; 0 = unlimited
	Logger             *slog.Logger
}

// SandboxService is the single shared core called by both the REST API and MCP Server.
type SandboxService struct {
	store         SandboxStore
	provider      provider.Provider
	daemon        *daemonClient
	tarballClient *http.Client
	cfg           ServiceConfig
	logger        *slog.Logger

	// Fixed-size striped mutex array prevents unbounded memory growth on arbitrary sandbox IDs.
	sbLocks  [256]sync.Mutex
	createMu sync.Mutex
}

// NewSandboxService constructs a SandboxService.
func NewSandboxService(st SandboxStore, prov provider.Provider, cfg ServiceConfig) *SandboxService {
	cfg.DefaultImage = cmp.Or(cfg.DefaultImage, defaultImage)
	cfg.PreviewScheme = cmp.Or(cfg.PreviewScheme, "https")
	// Fail closed on image selection: when AllowedImages is unset, only DefaultImage is permitted.
	if len(cfg.AllowedImages) == 0 {
		cfg.AllowedImages = []string{cfg.DefaultImage}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &SandboxService{
		store:         st,
		provider:      prov,
		daemon:        newDaemonClient(prov),
		tarballClient: newSSRFSafeHTTPClient(),
		cfg:           cfg,
		logger:        logger,
	}
}

func (s *SandboxService) isImageAllowed(image string) bool {
	return slices.Contains(s.cfg.AllowedImages, image)
}

func (s *SandboxService) lockSandbox(id string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	mu := &s.sbLocks[h.Sum32()%uint32(len(s.sbLocks))]
	mu.Lock()
	return mu.Unlock
}

func (s *SandboxService) getSandboxForTenant(ctx context.Context, id string) (store.Sandbox, error) {
	sb, err := s.store.GetSandbox(ctx, id)
	if err != nil {
		return store.Sandbox{}, err
	}
	if tenant := TenantFromContext(ctx); tenant != "" && sb.TenantID != tenant {
		return store.Sandbox{}, store.ErrNotFound
	}
	return sb, nil
}

func (s *SandboxService) getSnapshotForTenant(ctx context.Context, id string) (store.Snapshot, error) {
	snap, err := s.store.GetSnapshot(ctx, id)
	if err != nil {
		return store.Snapshot{}, err
	}
	if tenant := TenantFromContext(ctx); tenant != "" && snap.TenantID != tenant {
		return store.Snapshot{}, store.ErrNotFound
	}
	return snap, nil
}

// CreateSandbox provisions a MicroVM, mounts Amazon S3 Files, and bootstraps tarball/snapshot sources.
func (s *SandboxService) CreateSandbox(ctx context.Context, req CreateSandboxRequest) (SandboxView, error) {
	if err := validatePorts(req.Ports); err != nil {
		return SandboxView{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	for _, m := range req.Mounts {
		if _, _, err := guest.ValidateMountSpec("", m); err != nil {
			return SandboxView{}, fmt.Errorf("%w: mount %q: %w", ErrInvalidInput, m.Alias, err)
		}
	}

	image := cmp.Or(req.Image, s.cfg.DefaultImage)
	persistent := true
	if req.Persistent != nil {
		persistent = *req.Persistent
	}
	maxDur := req.MaxDurationSec
	if maxDur <= 0 || maxDur > defaultMaxDurationSec {
		maxDur = defaultMaxDurationSec
	}
	idleSec := req.IdleTimeoutSec
	if idleSec <= 0 {
		idleSec = defaultIdleTimeoutSec
	}
	if idleSec > maxDur {
		idleSec = maxDur
	}

	// Validate optional bootstrap source before spending compute.
	var snap store.Snapshot
	if req.Source != nil {
		switch req.Source.Type {
		case protocol.SourceTypeTarball:
			if err := validateTarballURL(req.Source.URL); err != nil {
				return SandboxView{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
			}
		case protocol.SourceTypeSnapshot:
			var err error
			snap, err = s.getSnapshotForTenant(ctx, req.Source.SnapshotID)
			if err != nil {
				return SandboxView{}, fmt.Errorf("lookup snapshot %q: %w", req.Source.SnapshotID, err)
			}
			if req.Image == "" && snap.Image != "" {
				image = snap.Image
			}
		default:
			return SandboxView{}, fmt.Errorf("%w: unsupported source type %q", ErrInvalidInput, req.Source.Type)
		}
	}

	if !s.isImageAllowed(image) {
		return SandboxView{}, fmt.Errorf("%w: image %q is not in the approved image allowlist", ErrForbidden, image)
	}

	// Scope temporary STS credentials for any initial S3 mounts.
	mountsWithCreds := make([]protocol.MountWithCreds, 0, len(req.Mounts))
	for _, m := range req.Mounts {
		creds, err := s.provider.ScopeS3Credentials(ctx, m)
		if err != nil {
			return SandboxView{}, fmt.Errorf("%w: scope credentials for mount %q: %w", ErrForbidden, m.Alias, err)
		}
		mountsWithCreds = append(mountsWithCreds, protocol.MountWithCreds{
			Spec:        m,
			Credentials: creds,
		})
	}

	id := "sbx_" + strings.ToLower(rand.Text()[:16])
	secret := rand.Text() + rand.Text()
	now := time.Now().UTC()

	sb := store.Sandbox{
		ID:             id,
		TenantID:       TenantFromContext(ctx),
		Name:           req.Name,
		Image:          image,
		Status:         store.SandboxStatusCreating,
		Persistent:     persistent,
		DaemonSecret:   secret,
		Ports:          req.Ports,
		Mounts:         req.Mounts,
		Tags:           req.Tags,
		IdleTimeoutSec: idleSec,
		MaxDurationSec: maxDur,
		LastActivityAt: now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	// Persist the creating row atomically under createMu when a fleet quota is enforced
	// so concurrent CreateSandbox requests cannot race past MaxActiveSandboxes.
	s.createMu.Lock()
	if s.cfg.MaxActiveSandboxes > 0 {
		active, err := s.store.CountActiveSandboxes(ctx)
		if err != nil {
			s.createMu.Unlock()
			return SandboxView{}, fmt.Errorf("check active sandbox quota: %w", err)
		}
		if active >= s.cfg.MaxActiveSandboxes {
			s.createMu.Unlock()
			return SandboxView{}, fmt.Errorf("%w: active sandbox quota (%d) reached", ErrConflict, s.cfg.MaxActiveSandboxes)
		}
	}
	if err := s.store.CreateSandbox(ctx, sb); err != nil {
		s.createMu.Unlock()
		return SandboxView{}, fmt.Errorf("persist sandbox: %w", err)
	}
	s.createMu.Unlock()

	inst, err := s.provider.Start(ctx, provider.StartSpec{
		SandboxID:       id,
		ImageIdentifier: image,
		IdleTimeoutSec:  idleSec,
		MaxDurationSec:  maxDur,
		RunHookPayload: protocol.RunHookPayload{
			SandboxID:    id,
			DaemonSecret: secret,
			Mounts:       mountsWithCreds,
		},
	})

	// Serialize creating -> running (or rollback) against concurrent TerminateSandbox.
	unlock := s.lockSandbox(id)
	cur, getErr := s.store.GetSandbox(ctx, id)
	if err != nil {
		targetStatus := store.SandboxStatusFailed
		rollbackSB := sb
		if getErr == nil && (cur.Status == store.SandboxStatusTerminating || cur.Status == store.SandboxStatusTerminated) {
			targetStatus = store.SandboxStatusTerminated
			rollbackSB = cur
		}
		rbErr := s.rollbackStart(ctx, rollbackSB, inst.ProviderID, targetStatus, err)
		unlock()
		return SandboxView{}, rbErr
	}
	if getErr != nil {
		rbErr := s.rollbackStart(ctx, sb, inst.ProviderID, store.SandboxStatusFailed, getErr)
		unlock()
		return SandboxView{}, rbErr
	}
	if cur.Status != store.SandboxStatusCreating {
		// Concurrent deletion won the race while provider.Start was in flight; terminate the new VM.
		rbErr := s.rollbackStart(ctx, cur, inst.ProviderID, store.SandboxStatusTerminated, fmt.Errorf("%w: sandbox %q was %s during creation", ErrConflict, id, cur.Status))
		unlock()
		return SandboxView{}, rbErr
	}

	sb.ProviderID = inst.ProviderID
	sb.Endpoint = inst.Endpoint
	sb.Status = store.SandboxStatusRunning
	sb.SessionStartedAt = new(inst.StartedAt)
	sb.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateSandbox(ctx, sb); err != nil {
		rbErr := s.rollbackStart(ctx, sb, inst.ProviderID, store.SandboxStatusFailed, err)
		unlock()
		return SandboxView{}, rbErr
	}
	unlock()

	// Bootstrap optional workspace source (tarball or snapshot).
	if req.Source != nil {
		if err := s.bootstrapSource(ctx, sb, *req.Source, snap); err != nil {
			rbCtx, rbCancel := rollbackContext(ctx)
			defer rbCancel()
			_ = s.TerminateSandbox(rbCtx, sb.ID)
			return SandboxView{}, fmt.Errorf("bootstrap source (%s): %w", req.Source.Type, err)
		}
	}

	return s.toView(sb), nil
}

// rollbackStart records ownership before cleanup so interrupted AWS calls can be retried.
func (s *SandboxService) rollbackStart(ctx context.Context, sb store.Sandbox, providerID string, status store.SandboxStatus, cause error) error {
	cleanupCtx, cancel := rollbackContext(ctx)
	defer cancel()
	sb.Status = status
	sb.ProviderID = providerID
	sb.Endpoint = ""
	sb.SessionStartedAt = nil
	sb.UpdatedAt = time.Now().UTC()
	if status == store.SandboxStatusArchived && providerID != "" {
		sb.Status = store.SandboxStatusArchiving
	} else if status == store.SandboxStatusTerminated && providerID != "" {
		sb.Status = store.SandboxStatusTerminating
	}
	recordErr := s.store.UpdateSandbox(cleanupCtx, sb)
	if providerID == "" {
		return errors.Join(cause, recordErr)
	}
	if err := s.provider.Terminate(cleanupCtx, providerID); err != nil {
		return errors.Join(cause, recordErr, err)
	}
	sb.Status = status
	sb.ProviderID = ""
	finalCtx, finish := rollbackContext(ctx)
	defer finish()
	return errors.Join(cause, s.store.UpdateSandbox(finalCtx, sb))
}

func (s *SandboxService) bootstrapSource(ctx context.Context, sb store.Sandbox, src protocol.Source, snap store.Snapshot) error {
	switch src.Type {
	case protocol.SourceTypeTarball:
		if err := validateTarballURL(src.URL); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
		if err != nil {
			return err
		}
		resp, err := s.tarballClient.Do(httpReq)
		if err != nil {
			return fmt.Errorf("download tarball: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("download tarball returned %d", resp.StatusCode)
		}
		return s.WriteTarGz(ctx, sb.ID, io.LimitReader(resp.Body, maxTarballBytes), "")

	case protocol.SourceTypeSnapshot:
		presigned, err := s.provider.PresignSnapshotDownload(ctx, snap.S3Key)
		if err != nil {
			return err
		}
		return s.daemon.doJSON(ctx, sb, http.MethodPost, "/snapshot/restore", protocol.SnapshotTransferRequest{
			PresignedURL: presigned,
		}, nil)

	default:
		return fmt.Errorf("%w: unsupported source type %q", ErrInvalidInput, src.Type)
	}
}

// GetSandbox returns sandbox details and computed preview URLs.
func (s *SandboxService) GetSandbox(ctx context.Context, id string) (SandboxView, error) {
	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil {
		return SandboxView{}, err
	}
	return s.toView(sb), nil
}

// ListSandboxes returns sandboxes optionally filtered by status and caller tenant.
func (s *SandboxService) ListSandboxes(ctx context.Context, status store.SandboxStatus) ([]SandboxView, error) {
	list, err := s.store.ListSandboxes(ctx, status)
	if err != nil {
		return nil, err
	}
	tenant := TenantFromContext(ctx)
	views := make([]SandboxView, 0, len(list))
	for _, sb := range list {
		if tenant != "" && sb.TenantID != tenant {
			continue
		}
		views = append(views, s.toView(sb))
	}
	return views, nil
}

// SuspendSandbox pauses compute billing via AWS SuspendMicrovm while preserving memory+disk.
func (s *SandboxService) SuspendSandbox(ctx context.Context, id string) (SandboxView, error) {
	unlock := s.lockSandbox(id)
	defer unlock()

	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil {
		return SandboxView{}, err
	}
	if sb.Status == store.SandboxStatusSuspended {
		return s.toView(sb), nil
	}
	if sb.Status != store.SandboxStatusRunning {
		return SandboxView{}, fmt.Errorf("%w: cannot suspend sandbox in state %q", ErrConflict, sb.Status)
	}
	if err := s.provider.Suspend(ctx, sb.ProviderID); err != nil {
		return SandboxView{}, err
	}
	sb.Status = store.SandboxStatusSuspended
	sb.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateSandbox(ctx, sb); err != nil {
		return SandboxView{}, err
	}
	return s.toView(sb), nil
}

// ResumeSandbox wakes a suspended MicroVM or transparently rehydrates an archived sandbox (>8h rollover).
func (s *SandboxService) ResumeSandbox(ctx context.Context, id string) (SandboxView, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return SandboxView{}, err
	}
	return s.toView(sb), nil
}

// ArchiveSandbox checkpoints /workspace to S3 and terminates the underlying MicroVM.
// Used automatically before AWS Lambda MicroVMs' 8-hour hard cap so persistent sandboxes never lose state.
func (s *SandboxService) ArchiveSandbox(ctx context.Context, id string) (SandboxView, error) {
	unlock := s.lockSandbox(id)
	defer unlock()

	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil {
		return SandboxView{}, err
	}
	if sb.Status == store.SandboxStatusArchiving {
		return s.finishArchive(ctx, sb)
	}
	if sb.Status == store.SandboxStatusSuspended {
		inst, err := s.provider.Resume(ctx, sb.ProviderID)
		if err != nil {
			return SandboxView{}, fmt.Errorf("resume before archive: %w", err)
		}
		sb.Endpoint = inst.Endpoint
		sb.Status = store.SandboxStatusRunning
		sb.UpdatedAt = time.Now().UTC()
		if err := s.store.UpdateSandbox(ctx, sb); err != nil {
			return SandboxView{}, err
		}
	} else if sb.Status != store.SandboxStatusRunning {
		return SandboxView{}, fmt.Errorf("%w: cannot archive sandbox in state %q", ErrConflict, sb.Status)
	}

	prevArchiveKey := sb.ArchiveS3Key
	key := fmt.Sprintf("archives/%s/%d.tar.zst", sb.ID, time.Now().UTC().UnixNano())
	putURL, err := s.provider.PresignSnapshotUpload(ctx, key)
	if err != nil {
		return SandboxView{}, err
	}
	var xfer protocol.SnapshotTransferResponse
	if err := s.daemon.doJSON(ctx, sb, http.MethodPost, "/snapshot/upload", protocol.SnapshotTransferRequest{
		PresignedURL: putURL,
	}, &xfer); err != nil {
		return SandboxView{}, fmt.Errorf("upload workspace archive: %w", err)
	}

	// Persist the new archive key BEFORE terminating the MicroVM so a crash or
	// termination failure never loses track of either the S3 archive or the running VM.
	sb.Status = store.SandboxStatusArchiving
	sb.ArchiveS3Key = key
	sb.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateSandbox(ctx, sb); err != nil {
		return SandboxView{}, err
	}

	rbCtx, rbCancel := rollbackContext(ctx)
	defer rbCancel()
	if prevArchiveKey != "" && prevArchiveKey != key {
		if err := s.provider.DeleteSnapshotObject(rbCtx, prevArchiveKey); err != nil {
			s.logger.Warn("cleanup superseded archive object failed", "sandboxId", sb.ID, "key", prevArchiveKey, "err", err)
		}
	}
	return s.finishArchive(ctx, sb)
}

// RetryArchive completes a persisted checkpoint if it still needs cleanup.
func (s *SandboxService) RetryArchive(ctx context.Context, id string) error {
	unlock := s.lockSandbox(id)
	defer unlock()
	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil || sb.Status != store.SandboxStatusArchiving {
		return err
	}
	_, err = s.finishArchive(ctx, sb)
	return err
}

func (s *SandboxService) finishArchive(ctx context.Context, sb store.Sandbox) (SandboxView, error) {
	cleanupCtx, cancel := rollbackContext(ctx)
	defer cancel()
	if err := s.provider.Terminate(cleanupCtx, sb.ProviderID); err != nil {
		return SandboxView{}, fmt.Errorf("archive termination pending: %w", err)
	}
	sb.Status = store.SandboxStatusArchived
	sb.ProviderID = ""
	sb.Endpoint = ""
	sb.SessionStartedAt = nil
	sb.UpdatedAt = time.Now().UTC()
	finalCtx, finish := rollbackContext(ctx)
	defer finish()
	if err := s.store.UpdateSandbox(finalCtx, sb); err != nil {
		return SandboxView{}, err
	}
	return s.toView(sb), nil
}

// TerminateSandbox destroys the MicroVM, deletes any rollover archive object, and marks the sandbox terminated.
// If provider termination or S3 cleanup fails, the corresponding resource identifier is retained in the store
// and an error is returned so callers can safely retry cleanup.
func (s *SandboxService) TerminateSandbox(ctx context.Context, id string) error {
	unlock := s.lockSandbox(id)
	defer unlock()

	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil {
		return err
	}
	rbCtx, rbCancel := rollbackContext(ctx)
	defer rbCancel()

	sb.Status = store.SandboxStatusTerminating
	sb.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateSandbox(rbCtx, sb); err != nil {
		return err
	}
	var cleanupErrs []error
	if sb.ProviderID != "" {
		if err := s.provider.Terminate(rbCtx, sb.ProviderID); err != nil {
			s.logger.Warn("provider terminate failed; retaining providerId for retry", "sandboxId", id, "providerId", sb.ProviderID, "err", err)
			cleanupErrs = append(cleanupErrs, fmt.Errorf("terminate microvm %s: %w", sb.ProviderID, err))
		} else {
			sb.ProviderID = ""
			sb.Endpoint = ""
			sb.SessionStartedAt = nil
		}
	}
	if sb.ArchiveS3Key != "" {
		if err := s.provider.DeleteSnapshotObject(rbCtx, sb.ArchiveS3Key); err != nil {
			s.logger.Warn("delete archive object failed; retaining archiveS3Key for retry", "sandboxId", id, "key", sb.ArchiveS3Key, "err", err)
			cleanupErrs = append(cleanupErrs, fmt.Errorf("delete archive %s: %w", sb.ArchiveS3Key, err))
		} else {
			sb.ArchiveS3Key = ""
		}
	}

	sb.UpdatedAt = time.Now().UTC()
	if len(cleanupErrs) > 0 {
		// Persist any partial cleanup progress while retaining failed resource IDs for retry.
		if updateErr := s.store.UpdateSandbox(rbCtx, sb); updateErr != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("persist partial cleanup state: %w", updateErr))
		}
		return errors.Join(cleanupErrs...)
	}

	sb.Status = store.SandboxStatusTerminated
	finalCtx, finish := rollbackContext(ctx)
	defer finish()
	return s.store.UpdateSandbox(finalCtx, sb)
}

// ExtendTimeout updates idle timeout (bounded by MaxDurationSec) and refreshes activity timestamp.
func (s *SandboxService) ExtendTimeout(ctx context.Context, id string, idleTimeoutSec int) (SandboxView, error) {
	unlock := s.lockSandbox(id)
	defer unlock()

	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil {
		return SandboxView{}, err
	}
	if sb.Status != store.SandboxStatusRunning && sb.Status != store.SandboxStatusSuspended && sb.Status != store.SandboxStatusArchived {
		return SandboxView{}, fmt.Errorf("%w: cannot extend timeout for sandbox in state %q", ErrConflict, sb.Status)
	}
	maxAllowed := sb.MaxDurationSec
	if maxAllowed <= 0 || maxAllowed > defaultMaxDurationSec {
		maxAllowed = defaultMaxDurationSec
	}
	if idleTimeoutSec <= 0 || idleTimeoutSec > maxAllowed {
		return SandboxView{}, fmt.Errorf("%w: idleTimeoutSec must be between 1 and %d", ErrInvalidInput, maxAllowed)
	}
	sb.IdleTimeoutSec = idleTimeoutSec
	sb.LastActivityAt = time.Now().UTC()
	sb.UpdatedAt = sb.LastActivityAt
	if err := s.store.UpdateSandbox(ctx, sb); err != nil {
		return SandboxView{}, err
	}
	return s.toView(sb), nil
}

// RunCommand executes a command inside the sandbox (auto-resumes if suspended/archived).
func (s *SandboxService) RunCommand(ctx context.Context, id string, req protocol.ExecRequest) (protocol.CommandInfo, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return protocol.CommandInfo{}, err
	}
	var out protocol.CommandInfo
	if err := s.daemon.doJSON(ctx, sb, http.MethodPost, "/cmd", req, &out); err != nil {
		return protocol.CommandInfo{}, err
	}
	s.touchActivity(ctx, sb.ID)
	return out, nil
}

func (s *SandboxService) GetCommand(ctx context.Context, id, cmdID string) (protocol.CommandInfo, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return protocol.CommandInfo{}, err
	}
	var out protocol.CommandInfo
	if err := s.daemon.doJSON(ctx, sb, http.MethodGet, "/cmd/"+url.PathEscape(cmdID), nil, &out); err != nil {
		return protocol.CommandInfo{}, err
	}
	return out, nil
}

func (s *SandboxService) StreamCommandLogs(ctx context.Context, id, cmdID string) (*http.Response, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.daemon.streamLogs(ctx, sb, cmdID)
}

func (s *SandboxService) KillCommand(ctx context.Context, id, cmdID string) error {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return err
	}
	return s.daemon.doJSON(ctx, sb, http.MethodPost, "/cmd/"+url.PathEscape(cmdID)+"/kill", nil, nil)
}

// WriteTarGz streams a Vercel-compatible application/gzip tarball directly into the sandbox.
func (s *SandboxService) WriteTarGz(ctx context.Context, id string, body io.Reader, cwd string) error {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return err
	}
	h := make(http.Header)
	h.Set("Content-Type", "application/gzip")
	if cwd != "" {
		h.Set("x-cwd", cwd)
	}
	resp, err := s.daemon.doRequest(ctx, s.daemon.streamClient, sb, http.MethodPost, "/fs/write", body, h)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		if resp.StatusCode == http.StatusBadRequest {
			return fmt.Errorf("%w: %s", ErrInvalidInput, strings.TrimSpace(string(msg)))
		}
		return fmt.Errorf("fs/write failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	s.touchActivity(ctx, sb.ID)
	return nil
}

func (s *SandboxService) WriteFilesJSON(ctx context.Context, id string, req protocol.FileWriteJSONRequest) (int, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return 0, err
	}
	var res struct {
		FilesWritten int `json:"filesWritten"`
	}
	if err := s.daemon.doJSON(ctx, sb, http.MethodPost, "/fs/write-json", req, &res); err != nil {
		return 0, err
	}
	s.touchActivity(ctx, sb.ID)
	return res.FilesWritten, nil
}

func (s *SandboxService) ReadFile(ctx context.Context, id string, req protocol.FileReadRequest) ([]byte, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	resp, err := s.daemon.doRequest(ctx, s.daemon.streamClient, sb, http.MethodPost, "/fs/read", bytes.NewReader(raw), h)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, store.ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		if resp.StatusCode == http.StatusBadRequest {
			return nil, fmt.Errorf("%w: %s", ErrInvalidInput, strings.TrimSpace(string(msg)))
		}
		return nil, fmt.Errorf("fs/read failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	const maxReadRespBytes = 16 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReadRespBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReadRespBytes {
		return nil, fmt.Errorf("%w: file exceeds max response size (%d bytes)", ErrInvalidInput, maxReadRespBytes)
	}
	s.touchActivity(ctx, sb.ID)
	return data, nil
}

func (s *SandboxService) Mkdir(ctx context.Context, id string, req protocol.MkdirRequest) (string, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return "", err
	}
	var res struct {
		Path string `json:"path"`
	}
	if err := s.daemon.doJSON(ctx, sb, http.MethodPost, "/fs/mkdir", req, &res); err != nil {
		return "", err
	}
	return res.Path, nil
}

func (s *SandboxService) ListDir(ctx context.Context, id, dir string) (protocol.FileListResponse, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return protocol.FileListResponse{}, err
	}
	path := "/fs/list"
	if dir != "" {
		path += "?path=" + url.QueryEscape(dir)
	}
	var out protocol.FileListResponse
	if err := s.daemon.doJSON(ctx, sb, http.MethodGet, path, nil, &out); err != nil {
		return protocol.FileListResponse{}, err
	}
	return out, nil
}

func (s *SandboxService) MountS3(ctx context.Context, id string, spec protocol.MountSpec) (protocol.MountInfo, error) {
	if _, _, err := guest.ValidateMountSpec("", spec); err != nil {
		return protocol.MountInfo{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	if _, err := s.ensureRunning(ctx, id); err != nil {
		return protocol.MountInfo{}, err
	}

	unlock := s.lockSandbox(id)
	defer unlock()

	// Reload under lock to guard against concurrent suspend/archive/terminate transitions.
	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil {
		return protocol.MountInfo{}, err
	}
	if sb.Status != store.SandboxStatusRunning {
		return protocol.MountInfo{}, fmt.Errorf("%w: sandbox %q is in state %q and cannot accept mounts", ErrConflict, id, sb.Status)
	}

	creds, err := s.provider.ScopeS3Credentials(ctx, spec)
	if err != nil {
		return protocol.MountInfo{}, fmt.Errorf("%w: %w", ErrForbidden, err)
	}
	var info protocol.MountInfo
	if err := s.daemon.doJSON(ctx, sb, http.MethodPost, "/mounts", protocol.MountWithCreds{
		Spec:        spec,
		Credentials: creds,
	}, &info); err != nil {
		return protocol.MountInfo{}, err
	}

	updated := false
	for i := range sb.Mounts {
		if sb.Mounts[i].Alias == spec.Alias {
			sb.Mounts[i] = spec
			updated = true
			break
		}
	}
	if !updated {
		sb.Mounts = append(sb.Mounts, spec)
	}
	sb.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateSandbox(ctx, sb); err != nil {
		return protocol.MountInfo{}, fmt.Errorf("persist mount spec: %w", err)
	}
	return info, nil
}

func (s *SandboxService) UnmountS3(ctx context.Context, id, alias string) error {
	if _, err := s.ensureRunning(ctx, id); err != nil {
		return err
	}

	unlock := s.lockSandbox(id)
	defer unlock()

	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil {
		return err
	}
	if sb.Status != store.SandboxStatusRunning {
		return fmt.Errorf("%w: sandbox %q is in state %q and cannot unmount", ErrConflict, id, sb.Status)
	}

	if err := s.daemon.doJSON(ctx, sb, http.MethodDelete, "/mounts/"+url.PathEscape(alias), nil, nil); err != nil {
		return err
	}

	sb.Mounts = slices.DeleteFunc(sb.Mounts, func(m protocol.MountSpec) bool {
		return m.Alias == alias
	})
	sb.UpdatedAt = time.Now().UTC()
	return s.store.UpdateSandbox(ctx, sb)
}

func (s *SandboxService) ListMounts(ctx context.Context, id string) ([]protocol.MountInfo, error) {
	sb, err := s.ensureRunning(ctx, id)
	if err != nil {
		return nil, err
	}
	var res struct {
		Mounts []protocol.MountInfo `json:"mounts"`
	}
	if err := s.daemon.doJSON(ctx, sb, http.MethodGet, "/mounts", nil, &res); err != nil {
		return nil, err
	}
	return res.Mounts, nil
}

// CreateSnapshot captures /workspace to S3 as a reusable forkable snapshot.
func (s *SandboxService) CreateSnapshot(ctx context.Context, sandboxID, name string) (store.Snapshot, error) {
	sb, err := s.ensureRunning(ctx, sandboxID)
	if err != nil {
		return store.Snapshot{}, err
	}

	snapID := "snp_" + strings.ToLower(rand.Text()[:16])
	key := fmt.Sprintf("snapshots/%s.tar.zst", snapID)
	putURL, err := s.provider.PresignSnapshotUpload(ctx, key)
	if err != nil {
		return store.Snapshot{}, err
	}

	var xfer protocol.SnapshotTransferResponse
	if err := s.daemon.doJSON(ctx, sb, http.MethodPost, "/snapshot/upload", protocol.SnapshotTransferRequest{
		PresignedURL: putURL,
	}, &xfer); err != nil {
		return store.Snapshot{}, fmt.Errorf("upload snapshot: %w", err)
	}

	snap := store.Snapshot{
		ID:              snapID,
		TenantID:        sb.TenantID,
		Name:            name,
		SourceSandboxID: sb.ID,
		Image:           sb.Image,
		S3Key:           key,
		SizeBytes:       xfer.Bytes,
		CreatedAt:       time.Now().UTC(),
	}
	if err := s.store.CreateSnapshot(ctx, snap); err != nil {
		rbCtx, rbCancel := rollbackContext(ctx)
		defer rbCancel()
		if delErr := s.provider.DeleteSnapshotObject(rbCtx, key); delErr != nil {
			s.logger.Warn("cleanup orphaned snapshot object failed", "snapshotId", snapID, "key", key, "err", delErr)
		}
		return store.Snapshot{}, err
	}
	return snap, nil
}

func (s *SandboxService) ListSnapshots(ctx context.Context) ([]store.Snapshot, error) {
	list, err := s.store.ListSnapshots(ctx)
	if err != nil {
		return nil, err
	}
	tenant := TenantFromContext(ctx)
	if tenant == "" {
		return list, nil
	}
	filtered := make([]store.Snapshot, 0, len(list))
	for _, snap := range list {
		if snap.TenantID == tenant {
			filtered = append(filtered, snap)
		}
	}
	return filtered, nil
}

func (s *SandboxService) DeleteSnapshot(ctx context.Context, snapID string) error {
	snap, err := s.getSnapshotForTenant(ctx, snapID)
	if err != nil {
		return err
	}
	if err := s.provider.DeleteSnapshotObject(ctx, snap.S3Key); err != nil {
		return fmt.Errorf("delete snapshot blob: %w", err)
	}
	return s.store.DeleteSnapshot(ctx, snapID)
}

// PreviewTarget resolves the upstream URL and auth headers for a declared exposed sandbox port.
// Port exposure is verified BEFORE waking or rehydrating a suspended/archived sandbox.
func (s *SandboxService) PreviewTarget(ctx context.Context, sandboxID string, port int) (string, http.Header, error) {
	sb, err := s.getSandboxForTenant(ctx, sandboxID)
	if err != nil {
		return "", nil, err
	}
	if !slices.Contains(sb.Ports, port) {
		return "", nil, fmt.Errorf("%w: port %d is not exposed on sandbox %q", ErrForbidden, port, sandboxID)
	}
	sb, err = s.ensureRunning(ctx, sandboxID)
	if err != nil {
		return "", nil, err
	}
	s.touchActivity(ctx, sb.ID)
	return s.provider.PreviewEndpoint(ctx, sb.ProviderID, sb.Endpoint, port)
}

func (s *SandboxService) ensureRunning(ctx context.Context, id string) (store.Sandbox, error) {
	// Fast path: check without acquiring the per-sandbox transition lock.
	sb, err := s.getSandboxForTenant(ctx, id)
	if err != nil {
		return store.Sandbox{}, err
	}
	if sb.Status == store.SandboxStatusRunning {
		return sb, nil
	}

	// Slow path: serialize resume/rehydrate transitions per sandbox ID to prevent double-booting.
	unlock := s.lockSandbox(id)
	defer unlock()

	sb, err = s.getSandboxForTenant(ctx, id)
	if err != nil {
		return store.Sandbox{}, err
	}

	switch sb.Status {
	case store.SandboxStatusRunning:
		return sb, nil

	case store.SandboxStatusSuspended:
		inst, err := s.provider.Resume(ctx, sb.ProviderID)
		if err != nil {
			return store.Sandbox{}, err
		}
		sb.Endpoint = inst.Endpoint

		// Remount all required Amazon S3 Files mounts BEFORE publishing running state
		// so commands never execute against an unmounted /mnt/s3/<alias> directory.
		for _, m := range sb.Mounts {
			creds, err := s.provider.ScopeS3Credentials(ctx, m)
			if err != nil {
				rbCtx, rbCancel := rollbackContext(ctx)
				_ = s.provider.Suspend(rbCtx, sb.ProviderID)
				rbCancel()
				return store.Sandbox{}, fmt.Errorf("resume scope s3files creds (%s): %w", m.Alias, err)
			}
			if err := s.daemon.doJSON(ctx, sb, http.MethodPost, "/mounts", protocol.MountWithCreds{
				Spec:        m,
				Credentials: creds,
			}, nil); err != nil {
				rbCtx, rbCancel := rollbackContext(ctx)
				_ = s.provider.Suspend(rbCtx, sb.ProviderID)
				rbCancel()
				return store.Sandbox{}, fmt.Errorf("resume remount s3files (%s): %w", m.Alias, err)
			}
		}

		sb.Status = store.SandboxStatusRunning
		sb.LastActivityAt = time.Now().UTC()
		sb.UpdatedAt = sb.LastActivityAt
		if err := s.store.UpdateSandbox(ctx, sb); err != nil {
			return store.Sandbox{}, err
		}
		return sb, nil

	case store.SandboxStatusArchived:
		return s.rehydrateArchivedLocked(ctx, sb)

	default:
		return store.Sandbox{}, fmt.Errorf("%w: sandbox %q is in state %q and cannot accept operations", ErrConflict, id, sb.Status)
	}
}

func (s *SandboxService) rehydrateArchivedLocked(ctx context.Context, sb store.Sandbox) (store.Sandbox, error) {
	if !s.isImageAllowed(sb.Image) {
		return store.Sandbox{}, fmt.Errorf("%w: image %q is not in the approved image allowlist", ErrForbidden, sb.Image)
	}

	mountsWithCreds := make([]protocol.MountWithCreds, 0, len(sb.Mounts))
	for _, m := range sb.Mounts {
		creds, err := s.provider.ScopeS3Credentials(ctx, m)
		if err != nil {
			return store.Sandbox{}, fmt.Errorf("rehydrate scope s3 creds (%s): %w", m.Alias, err)
		}
		mountsWithCreds = append(mountsWithCreds, protocol.MountWithCreds{Spec: m, Credentials: creds})
	}

	// Atomically reserve an active sandbox quota slot by transitioning archived -> creating.
	s.createMu.Lock()
	if s.cfg.MaxActiveSandboxes > 0 {
		active, err := s.store.CountActiveSandboxes(ctx)
		if err != nil {
			s.createMu.Unlock()
			return store.Sandbox{}, fmt.Errorf("check active sandbox quota: %w", err)
		}
		if active >= s.cfg.MaxActiveSandboxes {
			s.createMu.Unlock()
			return store.Sandbox{}, fmt.Errorf("%w: active sandbox quota (%d) reached", ErrConflict, s.cfg.MaxActiveSandboxes)
		}
	}
	sb.Status = store.SandboxStatusCreating
	sb.UpdatedAt = time.Now().UTC()
	if err := s.store.UpdateSandbox(ctx, sb); err != nil {
		s.createMu.Unlock()
		return store.Sandbox{}, fmt.Errorf("reserve rehydration slot: %w", err)
	}
	s.createMu.Unlock()

	secret := rand.Text() + rand.Text()
	inst, err := s.provider.Start(ctx, provider.StartSpec{
		SandboxID:       sb.ID,
		ImageIdentifier: sb.Image,
		IdleTimeoutSec:  sb.IdleTimeoutSec,
		MaxDurationSec:  sb.MaxDurationSec,
		RunHookPayload: protocol.RunHookPayload{
			SandboxID:    sb.ID,
			DaemonSecret: secret,
			Mounts:       mountsWithCreds,
		},
	})
	if err != nil {
		return store.Sandbox{}, s.rollbackStart(ctx, sb, inst.ProviderID, store.SandboxStatusArchived, fmt.Errorf("rehydrate start microvm: %w", err))
	}

	sb.ProviderID = inst.ProviderID
	sb.Endpoint = inst.Endpoint
	sb.DaemonSecret = secret
	sb.Status = store.SandboxStatusRunning
	sb.SessionStartedAt = new(inst.StartedAt)
	sb.LastActivityAt = time.Now().UTC()
	sb.UpdatedAt = sb.LastActivityAt

	if sb.ArchiveS3Key != "" {
		getURL, err := s.provider.PresignSnapshotDownload(ctx, sb.ArchiveS3Key)
		if err != nil {
			return store.Sandbox{}, s.rollbackStart(ctx, sb, inst.ProviderID, store.SandboxStatusArchived, err)
		}
		if err := s.daemon.doJSON(ctx, sb, http.MethodPost, "/snapshot/restore", protocol.SnapshotTransferRequest{
			PresignedURL: getURL,
		}, nil); err != nil {
			return store.Sandbox{}, s.rollbackStart(ctx, sb, inst.ProviderID, store.SandboxStatusArchived, fmt.Errorf("rehydrate restore archive: %w", err))
		}
	}

	if err := s.store.UpdateSandbox(ctx, sb); err != nil {
		return store.Sandbox{}, s.rollbackStart(ctx, sb, inst.ProviderID, store.SandboxStatusArchived, err)
	}
	return sb, nil
}

func (s *SandboxService) touchActivity(ctx context.Context, id string) {
	if err := s.store.TouchActivity(ctx, id, time.Now().UTC()); err != nil {
		s.logger.Warn("touch sandbox activity failed", "sandboxId", id, "err", err)
	}
}

func (s *SandboxService) toView(sb store.Sandbox) SandboxView {
	v := SandboxView{Sandbox: sb}
	if len(sb.Ports) > 0 && s.cfg.PreviewBaseDomain != "" {
		v.PreviewURLs = make(map[string]string, len(sb.Ports))
		for _, p := range sb.Ports {
			v.PreviewURLs[fmt.Sprintf("%d", p)] = fmt.Sprintf("%s://%d-%s.%s", s.cfg.PreviewScheme, p, sb.ID, s.cfg.PreviewBaseDomain)
		}
	}
	return v
}

func validatePorts(ports []int) error {
	if len(ports) > maxExposedPorts {
		return fmt.Errorf("at most %d ports may be exposed", maxExposedPorts)
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("invalid port %d", p)
		}
		if p == daemonDataPort || p == provider.InternalHookPort {
			return fmt.Errorf("port %d is reserved for internal Airlock services", p)
		}
	}
	return nil
}

func rollbackContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
}

func validateTarballURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("tarball source url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid tarball url: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("tarball url scheme %q is not allowed (must be http or https)", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("tarball url must include a hostname")
	}
	return nil
}

func newSSRFSafeHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if IsRestrictedIP(ip) {
					return nil, fmt.Errorf("%w: tarball host %q resolved to restricted IP %s", ErrForbidden, host, ip)
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses found for %q", host)
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return validateTarballURL(req.URL.String())
		},
	}
}

// restrictedPrefixes covers all IANA special-purpose / non-public IPv4 and IPv6 ranges,
// including Linux 0.0.0.0/8 (routed to loopback), CGNAT/VPC 100.64.0.0/10, NAT64, and reserved blocks.
var restrictedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network" (RFC 1122; routes to loopback on Linux)
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / AWS VPC secondary / Tailscale (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),     // Loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-local / Cloud IMDS
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918 private
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918 private
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved & Limited Broadcast (255.255.255.255/32)
	netip.MustParsePrefix("::/128"),          // Unspecified
	netip.MustParsePrefix("::1/128"),         // Loopback
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix (can target IPv4 IMDS)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),        // Discard-Only
	netip.MustParsePrefix("2001::/23"),       // IETF Protocol Assignments
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("fc00::/7"),        // Unique Local Addresses
	netip.MustParsePrefix("fe80::/10"),       // Link-local
	netip.MustParsePrefix("ff00::/8"),        // Multicast
}

// IsRestrictedIP reports whether ip falls into any loopback, private, link-local,
// CGNAT, NAT64, unspecified, multicast, or IANA special-purpose range.
func IsRestrictedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, pfx := range restrictedPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}
