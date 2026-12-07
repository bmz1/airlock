package core_test

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/provider"
	"github.com/bmz1/airlock/internal/store"
)

func TestIsRestrictedIP(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"0.0.0.1",            // Linux routes 0.0.0.0/8 to loopback
		"10.0.0.1",           // RFC1918
		"100.64.0.1",         // CGNAT / VPC shared space
		"100.127.255.254",    // CGNAT end
		"127.0.0.1",          // Loopback
		"169.254.169.254",    // Cloud IMDS
		"172.16.0.1",         // RFC1918
		"192.0.0.1",          // IETF protocol assignments
		"192.0.2.1",          // TEST-NET-1
		"192.168.1.1",        // RFC1918
		"198.18.0.1",         // Benchmarking
		"198.51.100.1",       // TEST-NET-2
		"203.0.113.5",        // TEST-NET-3
		"224.0.0.1",          // Multicast
		"240.0.0.1",          // Reserved
		"255.255.255.255",    // Limited broadcast
		"::",                 // Unspecified IPv6
		"::1",                // Loopback IPv6
		"64:ff9b::a9fe:a9fe", // NAT64 -> IMDS
		"64:ff9b:1::1",       // NAT64 local-use
		"100::1",             // Discard-Only
		"2001:db8::1",        // Documentation
		"fc00::1",            // ULA
		"fe80::1",            // Link-local
		"::ffff:0.0.0.1",     // IPv4-mapped 0.0.0.0/8
		"::ffff:100.64.0.1",  // IPv4-mapped CGNAT
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if !core.IsRestrictedIP(ip) {
			t.Errorf("IsRestrictedIP(%s) = false, want true", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		if core.IsRestrictedIP(ip) {
			t.Errorf("IsRestrictedIP(%s) = true, want false", raw)
		}
	}
}

func TestPreviewTargetChecksPortBeforeWakeup(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)
	lp.SetAllowPreview(true)

	svc := core.NewSandboxService(st, lp, core.ServiceConfig{})
	sb, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{
		Name:  "sleepy",
		Ports: []int{3000},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if _, err := svc.SuspendSandbox(t.Context(), sb.ID); err != nil {
		t.Fatalf("SuspendSandbox: %v", err)
	}

	// Requesting an unexposed port must fail with ErrForbidden WITHOUT resuming the suspended VM.
	if _, _, err := svc.PreviewTarget(t.Context(), sb.ID, 9999); !errors.Is(err, core.ErrForbidden) {
		t.Fatalf("PreviewTarget(9999) err = %v, want ErrForbidden", err)
	}
	after, err := svc.GetSandbox(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != store.SandboxStatusSuspended {
		t.Fatalf("sandbox woke up to %q before port check!", after.Status)
	}
}

func TestQuotasTimeoutCapsAndTenantIsolation(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)

	svc := core.NewSandboxService(st, lp, core.ServiceConfig{
		MaxActiveSandboxes: 1,
	})

	ctxA := core.WithTenant(t.Context(), "tenant-a")
	ctxB := core.WithTenant(t.Context(), "tenant-b")

	// IdleTimeoutSec > MaxDurationSec is clamped.
	sbA, err := svc.CreateSandbox(ctxA, core.CreateSandboxRequest{
		Name:           "tenant-a-box",
		MaxDurationSec: 3600,
		IdleTimeoutSec: 999999,
	})
	if err != nil {
		t.Fatalf("CreateSandbox tenant A: %v", err)
	}
	if sbA.IdleTimeoutSec != 3600 {
		t.Fatalf("expected IdleTimeoutSec clamped to 3600, got %d", sbA.IdleTimeoutSec)
	}

	// ExtendTimeout beyond MaxDurationSec is rejected.
	if _, err := svc.ExtendTimeout(ctxA, sbA.ID, 7200); !errors.Is(err, core.ErrInvalidInput) {
		t.Fatalf("ExtendTimeout(7200) err = %v, want ErrInvalidInput", err)
	}

	// Active sandbox quota enforces cap.
	if _, err := svc.CreateSandbox(ctxB, core.CreateSandboxRequest{Name: "over-quota"}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("CreateSandbox over quota err = %v, want ErrConflict", err)
	}

	// Tenant A creates a snapshot; Tenant B cannot see or touch Tenant A's sandbox or snapshot.
	snapA, err := svc.CreateSnapshot(ctxA, sbA.ID, "snap-a")
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	if _, err := svc.GetSandbox(ctxB, sbA.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tenant B GetSandbox err = %v, want ErrNotFound", err)
	}
	if _, err := svc.RunCommand(ctxB, sbA.ID, protocol.ExecRequest{Command: "id", Wait: true}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tenant B RunCommand err = %v, want ErrNotFound", err)
	}
	if err := svc.DeleteSnapshot(ctxB, snapA.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tenant B DeleteSnapshot err = %v, want ErrNotFound", err)
	}
	listB, err := svc.ListSandboxes(ctxB, "")
	if err != nil || len(listB) != 0 {
		t.Fatalf("tenant B ListSandboxes = %v (err=%v), want empty", listB, err)
	}
	snapsB, err := svc.ListSnapshots(ctxB)
	if err != nil || len(snapsB) != 0 {
		t.Fatalf("tenant B ListSnapshots = %v (err=%v), want empty", snapsB, err)
	}

	// Archive and terminate cleans up ArchiveS3Key and frees quota.
	archived, err := svc.ArchiveSandbox(ctxA, sbA.ID)
	if err != nil {
		t.Fatalf("ArchiveSandbox: %v", err)
	}
	if archived.ArchiveS3Key == "" {
		t.Fatal("expected ArchiveS3Key")
	}
	if err := svc.TerminateSandbox(ctxA, sbA.ID); err != nil {
		t.Fatalf("TerminateSandbox: %v", err)
	}
	termView, err := svc.GetSandbox(ctxA, sbA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if termView.ArchiveS3Key != "" {
		t.Fatalf("expected ArchiveS3Key cleared on terminate, got %q", termView.ArchiveS3Key)
	}
}

func TestApprovedImageAllowlist(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)

	svc := core.NewSandboxService(st, lp, core.ServiceConfig{
		DefaultImage:  "approved-base",
		AllowedImages: []string{"approved-base", "approved-python"},
	})

	if _, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{
		Name:  "untrusted-image",
		Image: "arn:aws:lambda:us-east-1:999999999999:microvm-image:evil",
	}); !errors.Is(err, core.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for unapproved image, got %v", err)
	}

	okView, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{
		Name:  "ok-image",
		Image: "approved-python",
	})
	if err != nil {
		t.Fatalf("expected approved image to succeed, got %v", err)
	}
	if okView.Image != "approved-python" {
		t.Fatalf("image = %q, want approved-python", okView.Image)
	}
}

func TestRehydrationRespectsActiveSandboxQuota(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)

	svc := core.NewSandboxService(st, lp, core.ServiceConfig{MaxActiveSandboxes: 1})

	sbA, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{Name: "a"})
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	if _, err := svc.ArchiveSandbox(t.Context(), sbA.ID); err != nil {
		t.Fatalf("archive A: %v", err)
	}

	// Archiving A freed the single quota slot, so creating B succeeds.
	sbB, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{Name: "b"})
	if err != nil {
		t.Fatalf("create B: %v", err)
	}

	// Rehydrating A while B occupies the quota must fail with ErrConflict and leave A archived.
	if _, err := svc.ResumeSandbox(t.Context(), sbA.ID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("expected ErrConflict rehydrating A at quota, got %v", err)
	}
	afterDenied, err := svc.GetSandbox(t.Context(), sbA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterDenied.Status != store.SandboxStatusArchived {
		t.Fatalf("expected A to remain archived after quota denial, got %q", afterDenied.Status)
	}

	// Once B is terminated, A rehydrates cleanly.
	if err := svc.TerminateSandbox(t.Context(), sbB.ID); err != nil {
		t.Fatalf("terminate B: %v", err)
	}
	resumed, err := svc.ResumeSandbox(t.Context(), sbA.ID)
	if err != nil {
		t.Fatalf("expected A to rehydrate after B terminated, got %v", err)
	}
	if resumed.Status != store.SandboxStatusRunning {
		t.Fatalf("expected A running, got %q", resumed.Status)
	}
}

type faultInjectingProvider struct {
	provider.Provider
	onTerminate      context.CancelFunc
	failReadiness    atomic.Bool
	failTerminate    atomic.Bool
	failDeleteObject atomic.Bool
}

func (f *faultInjectingProvider) Start(ctx context.Context, spec provider.StartSpec) (provider.InstanceInfo, error) {
	if f.failReadiness.Load() {
		return provider.InstanceInfo{ProviderID: "allocated-vm"}, errors.New("readiness failed")
	}
	return f.Provider.Start(ctx, spec)
}

func (f *faultInjectingProvider) Terminate(ctx context.Context, providerID string) error {
	if f.failTerminate.Load() {
		return errors.New("injected terminate failure")
	}
	err := f.Provider.Terminate(ctx, providerID)
	if f.onTerminate != nil {
		f.onTerminate()
	}
	return err
}

func (f *faultInjectingProvider) DeleteSnapshotObject(ctx context.Context, key string) error {
	if f.failDeleteObject.Load() {
		return errors.New("injected s3 delete failure")
	}
	return f.Provider.DeleteSnapshotObject(ctx, key)
}

func TestArchiveAndTerminateRetainIDsOnCleanupFailure(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)

	fp := &faultInjectingProvider{Provider: lp}
	svc := core.NewSandboxService(st, fp, core.ServiceConfig{})

	sb, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{Name: "cleanup-test"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// 1. Archive with failing Terminate must persist ArchiveS3Key, retain ProviderID, and return an error.
	fp.failTerminate.Store(true)
	if _, err := svc.ArchiveSandbox(t.Context(), sb.ID); err == nil {
		t.Fatal("expected ArchiveSandbox to return error when provider Terminate fails")
	}
	afterArchiveFail, err := svc.GetSandbox(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterArchiveFail.ArchiveS3Key == "" {
		t.Fatal("expected ArchiveS3Key to be persisted before Terminate")
	}
	if afterArchiveFail.ProviderID == "" {
		t.Fatal("expected ProviderID to be retained when Terminate fails")
	}
	if afterArchiveFail.Status == store.SandboxStatusArchived {
		t.Fatal("sandbox must not be marked archived while VM is still running")
	}

	// 2. TerminateSandbox with both Terminate and DeleteSnapshotObject failing must retain both IDs.
	fp.failDeleteObject.Store(true)
	if err := svc.TerminateSandbox(t.Context(), sb.ID); err == nil {
		t.Fatal("expected TerminateSandbox to return error when cleanup fails")
	}
	afterTermFail, err := svc.GetSandbox(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterTermFail.ProviderID == "" || afterTermFail.ArchiveS3Key == "" {
		t.Fatalf("expected both IDs retained on failed terminate, got providerId=%q archiveKey=%q",
			afterTermFail.ProviderID, afterTermFail.ArchiveS3Key)
	}
	if afterTermFail.Status == store.SandboxStatusTerminated {
		t.Fatal("sandbox must not be marked terminated while cleanup is pending")
	}

	// 3. Clearing Terminate fault (keeping DeleteSnapshotObject failing) clears ProviderID only.
	fp.failTerminate.Store(false)
	if err := svc.TerminateSandbox(t.Context(), sb.ID); err == nil {
		t.Fatal("expected TerminateSandbox to still return error while S3 delete fails")
	}
	afterPartial, err := svc.GetSandbox(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterPartial.ProviderID != "" {
		t.Fatalf("expected ProviderID cleared after successful Terminate, got %q", afterPartial.ProviderID)
	}
	if afterPartial.ArchiveS3Key == "" {
		t.Fatal("expected ArchiveS3Key still retained while S3 delete fails")
	}

	// 4. Clearing DeleteSnapshotObject fault lets retry finish and mark terminated.
	fp.failDeleteObject.Store(false)
	if err := svc.TerminateSandbox(t.Context(), sb.ID); err != nil {
		t.Fatalf("expected TerminateSandbox retry to succeed, got %v", err)
	}
	final, err := svc.GetSandbox(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != store.SandboxStatusTerminated || final.ProviderID != "" || final.ArchiveS3Key != "" {
		t.Fatalf("unexpected final state: %+v", final)
	}
}

func TestOversizedWorkspaceArchiveLeavesOriginalVMRunning(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)

	svc := core.NewSandboxService(st, lp, core.ServiceConfig{})
	sb, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{Name: "oversized"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// Create a 65 MiB sparse file (> 64 MiB maxTarFileBytes) quickly inside the workspace.
	res, err := svc.RunCommand(t.Context(), sb.ID, protocol.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", "dd if=/dev/zero of=big.bin bs=1 count=0 seek=68157440 2>/dev/null"},
		Wait:    true,
	})
	if err != nil || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("create sparse file failed: err=%v res=%+v", err, res)
	}

	// ArchiveSandbox must reject the oversized workspace and leave the original VM running.
	if _, err := svc.ArchiveSandbox(t.Context(), sb.ID); err == nil {
		t.Fatal("expected ArchiveSandbox to fail for >64 MiB file")
	}
	after, err := svc.GetSandbox(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != store.SandboxStatusRunning || after.ProviderID == "" {
		t.Fatalf("expected original VM to remain running, got status=%q providerId=%q", after.Status, after.ProviderID)
	}
	// Verify original VM is still live and responsive.
	ping, err := svc.RunCommand(t.Context(), sb.ID, protocol.ExecRequest{
		Command: "echo",
		Args:    []string{"still-alive"},
		Wait:    true,
	})
	if err != nil || ping.ExitCode == nil || *ping.ExitCode != 0 {
		t.Fatalf("original VM no longer responsive: err=%v res=%+v", err, ping)
	}
}

func TestReadinessFailureRetainsAllocatedVM(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fp := &faultInjectingProvider{}
	fp.failReadiness.Store(true)
	fp.failTerminate.Store(true)
	svc := core.NewSandboxService(st, fp, core.ServiceConfig{MaxActiveSandboxes: 1})
	if _, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{}); err == nil {
		t.Fatal("expected readiness error")
	}
	rows, err := st.ListSandboxes(t.Context(), store.SandboxStatusFailed)
	if err != nil || len(rows) != 1 || rows[0].ProviderID != "allocated-vm" {
		t.Fatalf("cleanup record: %+v, %v", rows, err)
	}
	n, err := st.CountActiveSandboxes(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("allocated VM counts as %d active, err=%v", n, err)
	}
}

func TestArchiveRetrySurvivesCancellationAfterTermination(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lp.Close()
	fp := &faultInjectingProvider{Provider: lp}
	svc := core.NewSandboxService(st, fp, core.ServiceConfig{})
	sb, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{})
	if err != nil {
		t.Fatal(err)
	}
	fp.failTerminate.Store(true)
	if _, err := svc.ArchiveSandbox(t.Context(), sb.ID); err == nil {
		t.Fatal("expected interrupted archive")
	}
	pending, err := st.GetSandbox(t.Context(), sb.ID)
	if err != nil || pending.Status != store.SandboxStatusArchiving || pending.ArchiveS3Key == "" {
		t.Fatalf("checkpoint: %+v, %v", pending, err)
	}
	fp.failTerminate.Store(false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fp.onTerminate = cancel
	restarted := core.NewSandboxService(st, fp, core.ServiceConfig{})
	if err := restarted.RetryArchive(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	done, err := st.GetSandbox(t.Context(), sb.ID)
	if err != nil || done.Status != store.SandboxStatusArchived || done.ProviderID != "" || done.ArchiveS3Key != pending.ArchiveS3Key {
		t.Fatalf("archive after retry: %+v, %v", done, err)
	}
}

type hookStartProvider struct {
	provider.Provider
	onStart func(ctx context.Context, sandboxID string)
	failS3  atomic.Bool
}

func (h *hookStartProvider) Start(ctx context.Context, spec provider.StartSpec) (provider.InstanceInfo, error) {
	if h.onStart != nil {
		h.onStart(ctx, spec.SandboxID)
	}
	return h.Provider.Start(ctx, spec)
}

func (h *hookStartProvider) ScopeS3Credentials(ctx context.Context, spec protocol.MountSpec) (protocol.STSCredentials, error) {
	if h.failS3.Load() {
		return protocol.STSCredentials{}, errors.New("injected STS failure")
	}
	return h.Provider.ScopeS3Credentials(ctx, spec)
}

func TestConcurrentDeleteDuringCreateDoesNotResurrect(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)

	hp := &hookStartProvider{Provider: lp}
	svc := core.NewSandboxService(st, hp, core.ServiceConfig{})

	// Simulate DELETE arriving while provider.Start is in flight.
	var createdID string
	hp.onStart = func(ctx context.Context, sandboxID string) {
		createdID = sandboxID
		if err := svc.TerminateSandbox(ctx, sandboxID); err != nil {
			t.Errorf("concurrent TerminateSandbox: %v", err)
		}
	}

	if _, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{Name: "raced"}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("expected ErrConflict when deleted during create, got %v", err)
	}
	got, err := st.GetSandbox(t.Context(), createdID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.SandboxStatusTerminated || got.ProviderID != "" {
		t.Fatalf("sandbox resurrected or leaked VM: status=%q providerId=%q", got.Status, got.ProviderID)
	}
}

func TestResumeMountFailureDoesNotMarkRunning(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	lp, err := provider.NewLocalProvider(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)

	hp := &hookStartProvider{Provider: lp}
	svc := core.NewSandboxService(st, hp, core.ServiceConfig{})

	sb, err := svc.CreateSandbox(t.Context(), core.CreateSandboxRequest{Name: "mount-resume"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := svc.SuspendSandbox(t.Context(), sb.ID); err != nil {
		t.Fatalf("suspend: %v", err)
	}

	// Attach a persisted mount record to the suspended sandbox and inject STS failure on resume.
	raw, err := st.GetSandbox(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw.Mounts = []protocol.MountSpec{{Alias: "data", FileSystemID: "fs-0123456789abcdef0", Mode: "ro"}}
	if err := st.UpdateSandbox(t.Context(), raw); err != nil {
		t.Fatal(err)
	}

	hp.failS3.Store(true)
	if _, err := svc.ResumeSandbox(t.Context(), sb.ID); err == nil {
		t.Fatal("expected ResumeSandbox to fail when required mount cannot be remounted")
	}
	after, err := st.GetSandbox(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != store.SandboxStatusSuspended {
		t.Fatalf("expected sandbox to remain suspended on mount failure, got %q", after.Status)
	}
}
