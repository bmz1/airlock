package provider

import (
	"context"
	"net/http"
	"time"

	"github.com/bmz1/airlock/internal/protocol"
)

// StartSpec describes parameters for starting a new MicroVM instance.
type StartSpec struct {
	SandboxID       string
	ImageIdentifier string
	IdleTimeoutSec  int
	MaxDurationSec  int
	RunHookPayload  protocol.RunHookPayload
}

// InstanceInfo describes a running or resumed MicroVM instance.
type InstanceInfo struct {
	ProviderID string
	Endpoint   string
	State      string
	StartedAt  time.Time
}

// Provider abstracts the underlying sandbox compute backend (AWS Lambda MicroVMs or Local dev).
type Provider interface {
	// Start returns the allocated ProviderID even if a subsequent readiness check fails.
	Start(ctx context.Context, spec StartSpec) (InstanceInfo, error)
	Suspend(ctx context.Context, providerID string) error
	Resume(ctx context.Context, providerID string) (InstanceInfo, error)
	Terminate(ctx context.Context, providerID string) error

	// AuthHeaders returns transport headers (e.g. X-aws-proxy-auth + X-aws-proxy-port)
	// required to reach the specified port on the MicroVM endpoint.
	AuthHeaders(ctx context.Context, providerID string, port int) (http.Header, error)

	// PreviewEndpoint resolves the upstream URL and auth headers for a declared exposed sandbox port.
	PreviewEndpoint(ctx context.Context, providerID, baseEndpoint string, port int) (string, http.Header, error)

	// ScopeS3Credentials mints temporary STS credentials scoped to spec.FileSystemID
	// (and optional spec.AccessPointID) and spec.Mode ("ro" or "rw").
	ScopeS3Credentials(ctx context.Context, spec protocol.MountSpec) (protocol.STSCredentials, error)

	// PresignSnapshotUpload returns a short-lived PUT URL for airlockd to upload a workspace tar.zst.
	PresignSnapshotUpload(ctx context.Context, key string) (string, error)

	// PresignSnapshotDownload returns a short-lived GET URL for airlockd to restore a workspace tar.zst.
	PresignSnapshotDownload(ctx context.Context, key string) (string, error)

	// DeleteSnapshotObject removes the persisted snapshot blob from object storage.
	DeleteSnapshotObject(ctx context.Context, key string) error
}
