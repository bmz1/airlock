package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambdamicrovms"
	lmvtypes "github.com/aws/aws-sdk-go-v2/service/lambdamicrovms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"golang.org/x/sync/singleflight"

	"github.com/bmz1/airlock/internal/guest"
	"github.com/bmz1/airlock/internal/protocol"
)

const (
	// AWSMaxMicroVMDurationSec is AWS Lambda MicroVMs' non-adjustable 8-hour hard cap.
	AWSMaxMicroVMDurationSec = 28800
	// InternalHookPort is reserved exclusively for AWS lifecycle hooks and never granted in auth tokens.
	InternalHookPort = 9000
	// maxRunHookPayloadBytes is AWS Lambda MicroVMs' RunHookPayload limit.
	maxRunHookPayloadBytes = 16384
	// statePollTimeout bounds how long Start/Suspend wait for async AWS state transitions.
	statePollTimeout = 2 * time.Minute
	// defaultMountSTSDurationSec is 1 hour, the maximum allowed by AWS STS for role-chained AssumeRole calls
	// (e.g. when airlock-server runs on ECS/EC2/EKS/Lambda using an IAM role).
	defaultMountSTSDurationSec = 3600
	minMountSTSDurationSec     = 900
)

// AWSConfig configures the AWS Lambda MicroVMs backend.
type AWSConfig struct {
	AWSConfig               aws.Config
	DefaultImageIdentifier  string
	ExecutionRoleARN        string
	MountAssumeRoleARN      string
	MountSTSDurationSec     int // Optional STS duration in seconds [900..28800]; defaults to 3600 for role-chaining compatibility
	SnapshotBucket          string
	EgressNetworkConnectors []string
	AllowedS3FileSystems    []string
}

type cachedToken struct {
	token     string
	expiresAt time.Time
}

// AWSMicroVMProvider implements Provider on top of AWS Lambda MicroVMs (June 2026).
type AWSMicroVMProvider struct {
	cfg         AWSConfig
	lmv         *lambdamicrovms.Client
	s3Client    *s3.Client
	s3Presigner *s3.PresignClient
	stsClient   *sts.Client
	allowedFS   map[string]struct{}

	tokenMu sync.RWMutex
	tokens  map[string]cachedToken
	tokenSF singleflight.Group
}

// NewAWSMicroVMProvider constructs a production AWS Lambda MicroVMs provider.
func NewAWSMicroVMProvider(cfg AWSConfig) *AWSMicroVMProvider {
	s3Client := s3.NewFromConfig(cfg.AWSConfig)
	cfg.SnapshotBucket = strings.TrimSpace(cfg.SnapshotBucket)
	allowed := make(map[string]struct{}, len(cfg.AllowedS3FileSystems))
	for _, fsID := range cfg.AllowedS3FileSystems {
		if trimmed := strings.TrimSpace(fsID); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	return &AWSMicroVMProvider{
		cfg:         cfg,
		lmv:         lambdamicrovms.NewFromConfig(cfg.AWSConfig),
		s3Client:    s3Client,
		s3Presigner: s3.NewPresignClient(s3Client),
		stsClient:   sts.NewFromConfig(cfg.AWSConfig),
		allowedFS:   allowed,
		tokens:      make(map[string]cachedToken),
	}
}

func (p *AWSMicroVMProvider) Start(ctx context.Context, spec StartSpec) (InstanceInfo, error) {
	img := cmp.Or(spec.ImageIdentifier, p.cfg.DefaultImageIdentifier)
	if img == "" {
		return InstanceInfo{}, errors.New("microvm image identifier is required")
	}

	maxDur := spec.MaxDurationSec
	if maxDur <= 0 || maxDur > AWSMaxMicroVMDurationSec {
		maxDur = AWSMaxMicroVMDurationSec
	}
	idleSec := spec.IdleTimeoutSec
	if idleSec <= 0 {
		idleSec = 600
	}
	// Give AWS IdlePolicy a 60s buffer past Airlock's reaper idle timeout and disable
	// transparent AWS auto-resume so Airlock stays in sync and remounts S3 Files cleanly.
	awsIdleSec := min(idleSec+60, maxDur)
	suspendedSec := max(maxDur-awsIdleSec, 60)

	payloadBytes, err := json.Marshal(spec.RunHookPayload)
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("marshal run hook payload: %w", err)
	}
	if len(payloadBytes) > maxRunHookPayloadBytes {
		return InstanceInfo{}, fmt.Errorf("run hook payload exceeds AWS %d byte limit (%d bytes)", maxRunHookPayloadBytes, len(payloadBytes))
	}

	in := &lambdamicrovms.RunMicrovmInput{
		ImageIdentifier:          aws.String(img),
		MaximumDurationInSeconds: aws.Int32(int32(maxDur)),
		RunHookPayload:           aws.String(string(payloadBytes)),
		IdlePolicy: &lmvtypes.IdlePolicy{
			AutoResumeEnabled:        aws.Bool(false),
			MaxIdleDurationSeconds:   aws.Int32(int32(awsIdleSec)),
			SuspendedDurationSeconds: aws.Int32(int32(suspendedSec)),
		},
	}
	if p.cfg.ExecutionRoleARN != "" {
		in.ExecutionRoleArn = aws.String(p.cfg.ExecutionRoleARN)
	}
	if len(p.cfg.EgressNetworkConnectors) > 0 {
		in.EgressNetworkConnectors = p.cfg.EgressNetworkConnectors
	}

	out, err := p.lmv.RunMicrovm(ctx, in)
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("aws RunMicrovm: %w", err)
	}

	vmID := aws.ToString(out.MicrovmId)
	endpoint := strings.TrimRight(aws.ToString(out.Endpoint), "/")
	state := out.State
	started := time.Now().UTC()
	if out.StartedAt != nil {
		started = out.StartedAt.UTC()
	}

	switch state {
	case lmvtypes.MicrovmStateRunning:
		// Already ready.
	case lmvtypes.MicrovmStatePending:
		readyOut, err := p.waitForState(ctx, vmID, lmvtypes.MicrovmStateRunning)
		if err != nil {
			return InstanceInfo{ProviderID: vmID}, fmt.Errorf("wait for microvm %s RUNNING: %w", vmID, err)
		}
		endpoint = strings.TrimRight(aws.ToString(readyOut.Endpoint), "/")
		state = readyOut.State
		if readyOut.StartedAt != nil {
			started = readyOut.StartedAt.UTC()
		}
	default:
		return InstanceInfo{ProviderID: vmID}, fmt.Errorf("aws RunMicrovm returned unexpected state %s (%s)", state, aws.ToString(out.StateReason))
	}

	return InstanceInfo{
		ProviderID: vmID,
		Endpoint:   endpoint,
		State:      string(state),
		StartedAt:  started,
	}, nil
}

func (p *AWSMicroVMProvider) Suspend(ctx context.Context, providerID string) error {
	_, err := p.lmv.SuspendMicrovm(ctx, &lambdamicrovms.SuspendMicrovmInput{
		MicrovmIdentifier: aws.String(providerID),
	})
	if err != nil {
		return fmt.Errorf("aws SuspendMicrovm: %w", err)
	}
	if _, err := p.waitForState(ctx, providerID, lmvtypes.MicrovmStateSuspended); err != nil {
		return fmt.Errorf("wait for microvm %s SUSPENDED: %w", providerID, err)
	}
	return nil
}

func (p *AWSMicroVMProvider) Resume(ctx context.Context, providerID string) (InstanceInfo, error) {
	_, err := p.lmv.ResumeMicrovm(ctx, &lambdamicrovms.ResumeMicrovmInput{
		MicrovmIdentifier: aws.String(providerID),
	})
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("aws ResumeMicrovm: %w", err)
	}

	getOut, err := p.waitForState(ctx, providerID, lmvtypes.MicrovmStateRunning)
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("aws GetMicrovm after resume: %w", err)
	}
	started := time.Now().UTC()
	if getOut.StartedAt != nil {
		started = getOut.StartedAt.UTC()
	}
	return InstanceInfo{
		ProviderID: aws.ToString(getOut.MicrovmId),
		Endpoint:   strings.TrimRight(aws.ToString(getOut.Endpoint), "/"),
		State:      string(getOut.State),
		StartedAt:  started,
	}, nil
}

var errTerminalMicroVMState = errors.New("microvm entered terminal state")

func (p *AWSMicroVMProvider) waitForState(ctx context.Context, providerID string, target lmvtypes.MicrovmState) (*lambdamicrovms.GetMicrovmOutput, error) {
	pollCtx, cancel := context.WithTimeout(ctx, statePollTimeout)
	defer cancel()

	delay := 150 * time.Millisecond
	for {
		out, err := p.lmv.GetMicrovm(pollCtx, &lambdamicrovms.GetMicrovmInput{
			MicrovmIdentifier: aws.String(providerID),
		})
		if err != nil {
			return nil, err
		}
		if out.State == target {
			return out, nil
		}
		if out.State == lmvtypes.MicrovmStateTerminating || out.State == lmvtypes.MicrovmStateTerminated {
			return nil, fmt.Errorf("%w %s (%s)", errTerminalMicroVMState, out.State, aws.ToString(out.StateReason))
		}
		timer := time.NewTimer(delay)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			return nil, pollCtx.Err()
		case <-timer.C:
		}
		if delay < 2*time.Second {
			delay = min(delay*2, 2*time.Second)
		}
	}
}

func (p *AWSMicroVMProvider) Terminate(ctx context.Context, providerID string) error {
	_, err := p.lmv.TerminateMicrovm(ctx, &lambdamicrovms.TerminateMicrovmInput{
		MicrovmIdentifier: aws.String(providerID),
	})
	if err != nil {
		if _, absent := errors.AsType[*lmvtypes.ResourceNotFoundException](err); absent {
			p.evictTokens(providerID)
			return nil
		}
		return fmt.Errorf("aws TerminateMicrovm: %w", err)
	}
	p.evictTokens(providerID)
	return nil
}

func (p *AWSMicroVMProvider) AuthHeaders(ctx context.Context, providerID string, port int) (http.Header, error) {
	if port == InternalHookPort {
		return nil, errors.New("access to internal lifecycle hook port 9000 is forbidden")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}

	cacheKey := fmt.Sprintf("%s:%d", providerID, port)
	now := time.Now()
	p.tokenMu.RLock()
	cached, ok := p.tokens[cacheKey]
	p.tokenMu.RUnlock()

	var token string
	if ok && now.Add(2*time.Minute).Before(cached.expiresAt) {
		token = cached.token
	} else {
		// Deduplicate concurrent token minting for the same (microvm, port) using a
		// detached timeout context so one cancelled caller does not fail concurrent waiters.
		v, err, _ := p.tokenSF.Do(cacheKey, func() (any, error) {
			mintCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()

			expMinutes := int32(45)
			out, err := p.lmv.CreateMicrovmAuthToken(mintCtx, &lambdamicrovms.CreateMicrovmAuthTokenInput{
				MicrovmIdentifier:   aws.String(providerID),
				ExpirationInMinutes: aws.Int32(expMinutes),
				AllowedPorts: []lmvtypes.PortSpecification{
					&lmvtypes.PortSpecificationMemberPort{Value: int32(port)},
				},
			})
			if err != nil {
				return "", fmt.Errorf("aws CreateMicrovmAuthToken: %w", err)
			}
			tok := cmp.Or(out.AuthToken["X-aws-proxy-auth"], out.AuthToken["x-aws-proxy-auth"])
			if tok == "" {
				return "", errors.New("aws CreateMicrovmAuthToken returned empty auth token")
			}

			expiry := time.Now().Add(time.Duration(expMinutes) * time.Minute)
			p.tokenMu.Lock()
			// Purge expired entries opportunistically so naturally terminated VMs don't leak entries.
			maps.DeleteFunc(p.tokens, func(_ string, ct cachedToken) bool {
				return !ct.expiresAt.After(now)
			})
			p.tokens[cacheKey] = cachedToken{token: tok, expiresAt: expiry}
			p.tokenMu.Unlock()
			return tok, nil
		})
		if err != nil {
			return nil, err
		}
		token = v.(string)
	}

	h := make(http.Header)
	h.Set("X-aws-proxy-auth", token)
	h.Set("X-aws-proxy-port", strconv.Itoa(port))
	return h, nil
}

func (p *AWSMicroVMProvider) PreviewEndpoint(ctx context.Context, providerID, baseEndpoint string, port int) (string, http.Header, error) {
	headers, err := p.AuthHeaders(ctx, providerID, port)
	if err != nil {
		return "", nil, err
	}
	return baseEndpoint, headers, nil
}

// BuildMountSessionPolicy constructs a least-privilege inline STS Session Policy JSON
// strictly scoped to an Amazon S3 Files filesystem (and optional access point).
func BuildMountSessionPolicy(spec protocol.MountSpec) (string, error) {
	if err := guest.ValidateS3FileSystemID(spec.FileSystemID); err != nil {
		return "", err
	}
	if err := guest.ValidateS3AccessPointID(spec.AccessPointID); err != nil {
		return "", err
	}
	if err := guest.ValidateS3Subpath(spec.Subpath); err != nil {
		return "", err
	}
	if err := guest.ValidateAWSRegion(spec.Region); err != nil {
		return "", err
	}
	mode := cmp.Or(spec.Mode, "ro")
	if mode != "ro" && mode != "rw" {
		return "", fmt.Errorf("invalid mount mode %q (must be 'ro' or 'rw')", spec.Mode)
	}

	region := cmp.Or(spec.Region, "*")
	fsARN := fmt.Sprintf("arn:aws:s3files:%s:*:file-system/%s", region, spec.FileSystemID)

	clientActions := []string{"s3files:ClientMount"}
	if mode == "rw" {
		clientActions = append(clientActions, "s3files:ClientWrite")
	}

	clientStmt := map[string]any{
		"Effect":   "Allow",
		"Action":   clientActions,
		"Resource": fsARN,
	}
	if spec.AccessPointID != "" {
		// Use ArnLike so wildcard account/region segments in apARN match cleanly.
		apARN := fmt.Sprintf("arn:aws:s3files:%s:*:access-point/%s", region, spec.AccessPointID)
		clientStmt["Condition"] = map[string]any{
			"ArnLike": map[string]any{
				"s3files:AccessPointArn": apARN,
			},
		}
	}

	// Keep s3files-endpoint:* in its own statement so AccessPointArn conditions on
	// s3files:ClientMount/ClientWrite do not inadvertently block endpoint transport calls.
	endpointStmt := map[string]any{
		"Effect":   "Allow",
		"Action":   []string{"s3files-endpoint:*"},
		"Resource": fsARN,
	}

	policyDoc, err := json.Marshal(map[string]any{
		"Version":   "2012-10-17",
		"Statement": []any{clientStmt, endpointStmt},
	})
	if err != nil {
		return "", err
	}
	return string(policyDoc), nil
}

func (p *AWSMicroVMProvider) ScopeS3Credentials(ctx context.Context, spec protocol.MountSpec) (protocol.STSCredentials, error) {
	// Fail closed when no Amazon S3 Files filesystems are explicitly allowlisted.
	if len(p.allowedFS) == 0 {
		return protocol.STSCredentials{}, errors.New("AIRLOCK_ALLOWED_S3FILES_IDS must be configured to allow Amazon S3 Files mounts")
	}
	if _, ok := p.allowedFS[spec.FileSystemID]; !ok {
		return protocol.STSCredentials{}, fmt.Errorf("fileSystemId %q is not in AIRLOCK_ALLOWED_S3FILES_IDS allowlist", spec.FileSystemID)
	}
	if p.cfg.MountAssumeRoleARN == "" {
		return protocol.STSCredentials{}, errors.New("AIRLOCK_MOUNT_ROLE_ARN is required to mint scoped S3 Files credentials")
	}

	if spec.Region == "" && p.cfg.AWSConfig.Region != "" {
		spec.Region = p.cfg.AWSConfig.Region
	}
	policyJSON, err := BuildMountSessionPolicy(spec)
	if err != nil {
		return protocol.STSCredentials{}, err
	}

	durSec := p.cfg.MountSTSDurationSec
	if durSec <= 0 {
		durSec = defaultMountSTSDurationSec
	}
	durSec = max(minMountSTSDurationSec, min(durSec, AWSMaxMicroVMDurationSec))

	out, err := p.stsClient.AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn:         aws.String(p.cfg.MountAssumeRoleARN),
		RoleSessionName: aws.String("airlock-" + sanitizeSessionName(spec.Alias)),
		DurationSeconds: aws.Int32(int32(durSec)),
		Policy:          aws.String(policyJSON),
	})
	if err != nil {
		return protocol.STSCredentials{}, fmt.Errorf("sts AssumeRole for s3files mount: %w", err)
	}

	return protocol.STSCredentials{
		AccessKeyID:     aws.ToString(out.Credentials.AccessKeyId),
		SecretAccessKey: aws.ToString(out.Credentials.SecretAccessKey),
		SessionToken:    aws.ToString(out.Credentials.SessionToken),
		Expiration:      aws.ToTime(out.Credentials.Expiration),
	}, nil
}

func (p *AWSMicroVMProvider) PresignSnapshotUpload(ctx context.Context, key string) (string, error) {
	if p.cfg.SnapshotBucket == "" {
		return "", errors.New("AIRLOCK_SNAPSHOT_BUCKET is not configured")
	}
	res, err := p.s3Presigner.PresignPutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(p.cfg.SnapshotBucket),
		Key:         aws.String(key),
		ContentType: aws.String("application/zstd"),
	}, s3.WithPresignExpires(15*time.Minute))
	if err != nil {
		return "", fmt.Errorf("presign snapshot upload: %w", err)
	}
	return res.URL, nil
}

func (p *AWSMicroVMProvider) PresignSnapshotDownload(ctx context.Context, key string) (string, error) {
	if p.cfg.SnapshotBucket == "" {
		return "", errors.New("AIRLOCK_SNAPSHOT_BUCKET is not configured")
	}
	res, err := p.s3Presigner.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(p.cfg.SnapshotBucket),
		Key:    aws.String(key),
	}, s3.WithPresignExpires(15*time.Minute))
	if err != nil {
		return "", fmt.Errorf("presign snapshot download: %w", err)
	}
	return res.URL, nil
}

func (p *AWSMicroVMProvider) DeleteSnapshotObject(ctx context.Context, key string) error {
	if p.cfg.SnapshotBucket == "" || key == "" {
		return nil
	}
	_, err := p.s3Client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(p.cfg.SnapshotBucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("delete snapshot object %q: %w", key, err)
	}
	return nil
}

func (p *AWSMicroVMProvider) evictTokens(providerID string) {
	prefix := providerID + ":"
	p.tokenMu.Lock()
	maps.DeleteFunc(p.tokens, func(k string, _ cachedToken) bool {
		return strings.HasPrefix(k, prefix)
	})
	p.tokenMu.Unlock()
}

func sanitizeSessionName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "mount"
	}
	if len(out) > 40 {
		return out[:40]
	}
	return out
}
