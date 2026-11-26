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
)

// AWSConfig configures the AWS Lambda MicroVMs backend.
type AWSConfig struct {
	AWSConfig               aws.Config
	DefaultImageIdentifier  string
	ExecutionRoleARN        string
	MountAssumeRoleARN      string
	SnapshotBucket          string
	EgressNetworkConnectors []string
	AllowedS3Buckets        []string
}

type cachedToken struct {
	token     string
	expiresAt time.Time
}

// AWSMicroVMProvider implements Provider on top of AWS Lambda MicroVMs (June 2026).
type AWSMicroVMProvider struct {
	cfg           AWSConfig
	lmv           *lambdamicrovms.Client
	s3Client      *s3.Client
	s3Presigner   *s3.PresignClient
	stsClient     *sts.Client
	allowedBucket map[string]struct{}

	tokenMu sync.RWMutex
	tokens  map[string]cachedToken
	tokenSF singleflight.Group
}

// NewAWSMicroVMProvider constructs a production AWS Lambda MicroVMs provider.
func NewAWSMicroVMProvider(cfg AWSConfig) *AWSMicroVMProvider {
	s3Client := s3.NewFromConfig(cfg.AWSConfig)
	cfg.SnapshotBucket = strings.TrimSpace(cfg.SnapshotBucket)
	allowed := make(map[string]struct{}, len(cfg.AllowedS3Buckets))
	for _, b := range cfg.AllowedS3Buckets {
		trimmed := strings.TrimSpace(b)
		if trimmed != "" && trimmed != cfg.SnapshotBucket {
			allowed[trimmed] = struct{}{}
		}
	}
	return &AWSMicroVMProvider{
		cfg:           cfg,
		lmv:           lambdamicrovms.NewFromConfig(cfg.AWSConfig),
		s3Client:      s3Client,
		s3Presigner:   s3.NewPresignClient(s3Client),
		stsClient:     sts.NewFromConfig(cfg.AWSConfig),
		allowedBucket: allowed,
		tokens:        make(map[string]cachedToken),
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
	suspendedSec := max(maxDur-idleSec, 60)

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
			AutoResumeEnabled:        aws.Bool(true),
			MaxIdleDurationSeconds:   aws.Int32(int32(idleSec)),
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

	started := time.Now().UTC()
	if out.StartedAt != nil {
		started = out.StartedAt.UTC()
	}

	return InstanceInfo{
		ProviderID: aws.ToString(out.MicrovmId),
		Endpoint:   strings.TrimRight(aws.ToString(out.Endpoint), "/"),
		State:      string(out.State),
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
	return nil
}

func (p *AWSMicroVMProvider) Resume(ctx context.Context, providerID string) (InstanceInfo, error) {
	_, err := p.lmv.ResumeMicrovm(ctx, &lambdamicrovms.ResumeMicrovmInput{
		MicrovmIdentifier: aws.String(providerID),
	})
	if err != nil {
		return InstanceInfo{}, fmt.Errorf("aws ResumeMicrovm: %w", err)
	}

	getOut, err := p.lmv.GetMicrovm(ctx, &lambdamicrovms.GetMicrovmInput{
		MicrovmIdentifier: aws.String(providerID),
	})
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

func (p *AWSMicroVMProvider) Terminate(ctx context.Context, providerID string) error {
	_, err := p.lmv.TerminateMicrovm(ctx, &lambdamicrovms.TerminateMicrovmInput{
		MicrovmIdentifier: aws.String(providerID),
	})
	if err != nil {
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
		// Deduplicate concurrent token minting for the same (microvm, port).
		v, err, _ := p.tokenSF.Do(cacheKey, func() (any, error) {
			expMinutes := int32(45)
			out, err := p.lmv.CreateMicrovmAuthToken(ctx, &lambdamicrovms.CreateMicrovmAuthTokenInput{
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
// strictly scoped to spec.Bucket and (if set) spec.Prefix with a mandatory trailing slash.
func BuildMountSessionPolicy(spec protocol.MountSpec) (string, error) {
	if err := guest.ValidateS3BucketName(spec.Bucket); err != nil {
		return "", err
	}
	if err := guest.ValidateS3Prefix(spec.Prefix); err != nil {
		return "", err
	}
	mode := cmp.Or(spec.Mode, "ro")
	if mode != "ro" && mode != "rw" {
		return "", fmt.Errorf("invalid mount mode %q (must be 'ro' or 'rw')", spec.Mode)
	}

	prefix := strings.Trim(strings.TrimSpace(spec.Prefix), "/")
	objectResource := fmt.Sprintf("arn:aws:s3:::%s/*", spec.Bucket)
	if prefix != "" {
		prefix += "/" // Mandatory trailing slash prevents sibling prefix escalation (e.g. team-a vs team-a-secrets).
		objectResource = fmt.Sprintf("arn:aws:s3:::%s/%s*", spec.Bucket, prefix)
	}

	actions := []string{"s3:GetObject"}
	if mode == "rw" {
		actions = append(actions, "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload")
	}

	listStmt := map[string]any{
		"Effect":   "Allow",
		"Action":   []string{"s3:ListBucket"},
		"Resource": fmt.Sprintf("arn:aws:s3:::%s", spec.Bucket),
	}
	if prefix != "" {
		listStmt["Condition"] = map[string]any{
			"StringLike": map[string]any{
				"s3:prefix": []string{prefix, prefix + "*"},
			},
		}
	}

	policyDoc, err := json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			listStmt,
			map[string]any{
				"Effect":   "Allow",
				"Action":   actions,
				"Resource": objectResource,
			},
		},
	})
	if err != nil {
		return "", err
	}
	return string(policyDoc), nil
}

func (p *AWSMicroVMProvider) ScopeS3Credentials(ctx context.Context, spec protocol.MountSpec) (protocol.STSCredentials, error) {
	// Never allow mounting the internal snapshot/archive state bucket.
	if p.cfg.SnapshotBucket != "" && spec.Bucket == p.cfg.SnapshotBucket {
		return protocol.STSCredentials{}, fmt.Errorf("mounting internal snapshot bucket %q is forbidden", spec.Bucket)
	}
	// Fail closed when no buckets are explicitly allowlisted.
	if len(p.allowedBucket) == 0 {
		return protocol.STSCredentials{}, errors.New("AIRLOCK_ALLOWED_S3_BUCKETS must be configured to allow S3 mounts")
	}
	if _, ok := p.allowedBucket[spec.Bucket]; !ok {
		return protocol.STSCredentials{}, fmt.Errorf("bucket %q is not in AIRLOCK_ALLOWED_S3_BUCKETS allowlist", spec.Bucket)
	}
	if p.cfg.MountAssumeRoleARN == "" {
		return protocol.STSCredentials{}, errors.New("AIRLOCK_MOUNT_ROLE_ARN is required to mint scoped S3 credentials")
	}

	policyJSON, err := BuildMountSessionPolicy(spec)
	if err != nil {
		return protocol.STSCredentials{}, err
	}

	out, err := p.stsClient.AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn:         aws.String(p.cfg.MountAssumeRoleARN),
		RoleSessionName: aws.String("airlock-" + sanitizeSessionName(spec.Alias)),
		DurationSeconds: aws.Int32(3600),
		Policy:          aws.String(policyJSON),
	})
	if err != nil {
		return protocol.STSCredentials{}, fmt.Errorf("sts AssumeRole for s3 mount: %w", err)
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
