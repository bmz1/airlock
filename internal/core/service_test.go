package core_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/provider"
	"github.com/bmz1/airlock/internal/store"
)

func TestIsRestrictedIP(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"0.0.0.1",           // Linux routes 0.0.0.0/8 to loopback
		"10.0.0.1",          // RFC1918
		"100.64.0.1",        // CGNAT / VPC shared space
		"100.127.255.254",   // CGNAT end
		"127.0.0.1",         // Loopback
		"169.254.169.254",   // Cloud IMDS
		"172.16.0.1",        // RFC1918
		"192.0.0.1",         // IETF protocol assignments
		"192.0.2.1",         // TEST-NET-1
		"192.168.1.1",       // RFC1918
		"198.18.0.1",        // Benchmarking
		"198.51.100.1",      // TEST-NET-2
		"203.0.113.5",       // TEST-NET-3
		"224.0.0.1",         // Multicast
		"240.0.0.1",         // Reserved
		"255.255.255.255",   // Limited broadcast
		"::",                // Unspecified IPv6
		"::1",               // Loopback IPv6
		"64:ff9b::a9fe:a9fe", // NAT64 -> IMDS
		"64:ff9b:1::1",      // NAT64 local-use
		"100::1",            // Discard-Only
		"2001:db8::1",       // Documentation
		"fc00::1",           // ULA
		"fe80::1",           // Link-local
		"::ffff:0.0.0.1",    // IPv4-mapped 0.0.0.0/8
		"::ffff:100.64.0.1", // IPv4-mapped CGNAT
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
