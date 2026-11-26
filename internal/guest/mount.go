package guest

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bmz1/airlock/internal/protocol"
)

// MountManager manages Mountpoint for Amazon S3 (mount-s3) FUSE mounts inside the MicroVM.
type MountManager struct {
	baseMountDir string
	sandboxUser  string
	mountBin     string

	mu     sync.RWMutex
	mounts map[string]activeMount
}

type activeMount struct {
	info protocol.MountInfo
	spec protocol.MountSpec
}

// NewMountManager constructs a MountManager rooted at /mnt/s3 (or custom baseMountDir).
func NewMountManager(baseMountDir, sandboxUser string) *MountManager {
	return &MountManager{
		baseMountDir: cmp.Or(baseMountDir, "/mnt/s3"),
		sandboxUser:  sandboxUser,
		mountBin:     "mount-s3",
		mounts:       make(map[string]activeMount),
	}
}

var s3BucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ValidateS3BucketName validates an S3 bucket name against AWS naming rules and rejects traversal/wildcards.
func ValidateS3BucketName(bucket string) error {
	if bucket == "" {
		return errors.New("bucket is required")
	}
	if !s3BucketRe.MatchString(bucket) || strings.Contains(bucket, "..") {
		return fmt.Errorf("invalid S3 bucket name %q", bucket)
	}
	return nil
}

// ValidateS3Prefix rejects IAM policy wildcards, policy variables, backslashes,
// control characters, leading '-', and '..' path traversal segments.
func ValidateS3Prefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	trimmed := strings.TrimSpace(prefix)
	if strings.HasPrefix(trimmed, "-") {
		return errors.New("prefix must not start with '-'")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return errors.New("prefix must not contain control characters")
		}
		if r == '*' || r == '?' || r == '$' || r == '\\' {
			return fmt.Errorf("prefix must not contain %q", r)
		}
	}
	for seg := range strings.SplitSeq(trimmed, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("prefix must not contain %q segment", seg)
		}
	}
	return nil
}

// ValidateMountSpec validates alias, bucket, mode, prefix, region, and path confinement.
func ValidateMountSpec(baseMountDir string, spec protocol.MountSpec) (mountPath, mode string, err error) {
	if err := validateAlias(spec.Alias); err != nil {
		return "", "", err
	}
	if err := ValidateS3BucketName(spec.Bucket); err != nil {
		return "", "", err
	}
	if err := ValidateS3Prefix(spec.Prefix); err != nil {
		return "", "", err
	}
	if spec.Region != "" && strings.HasPrefix(strings.TrimSpace(spec.Region), "-") {
		return "", "", errors.New("region must not start with '-'")
	}

	mode = cmp.Or(spec.Mode, "ro")
	if mode != "ro" && mode != "rw" {
		return "", "", fmt.Errorf("invalid mount mode %q (must be 'ro' or 'rw')", spec.Mode)
	}

	baseAbs, err := filepath.Abs(cmp.Or(baseMountDir, "/mnt/s3"))
	if err != nil {
		return "", "", err
	}
	if spec.Path == "" {
		mountPath = filepath.Join(baseAbs, spec.Alias)
	} else {
		rel, err := toWorkspaceRel(baseAbs, spec.Path)
		if err != nil || rel == "." {
			return "", "", fmt.Errorf("mount path %q must be a subdirectory of %s", spec.Path, baseAbs)
		}
		mountPath = filepath.Join(baseAbs, rel)
	}
	return mountPath, mode, nil
}

// Mount attaches an S3 bucket/prefix via mount-s3 using scoped temporary STS credentials.
func (mm *MountManager) Mount(ctx context.Context, req protocol.MountWithCreds) (protocol.MountInfo, error) {
	spec := req.Spec
	mountPath, mode, err := ValidateMountSpec(mm.baseMountDir, spec)
	if err != nil {
		return protocol.MountInfo{}, err
	}
	spec.Mode = mode

	if err := os.MkdirAll(mountPath, 0o755); err != nil {
		return protocol.MountInfo{}, fmt.Errorf("mkdir mountpoint: %w", err)
	}

	if _, err := exec.LookPath(mm.mountBin); err != nil {
		return protocol.MountInfo{}, fmt.Errorf("mount-s3 binary not installed in image: %w", err)
	}

	var args []string
	if spec.Prefix != "" {
		prefix := strings.TrimPrefix(spec.Prefix, "/")
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		args = append(args, "--prefix", prefix)
	}
	if spec.Region != "" {
		args = append(args, "--region", spec.Region)
	}
	if mode == "ro" {
		args = append(args, "--read-only")
	} else {
		args = append(args, "--allow-delete", "--allow-overwrite")
	}
	if uid, gid, drop, err := lookupSandboxUIDGID(mm.sandboxUser); err != nil {
		return protocol.MountInfo{}, err
	} else if drop {
		args = append(args,
			"--allow-other",
			"--uid", strconv.FormatUint(uint64(uid), 10),
			"--gid", strconv.FormatUint(uint64(gid), 10),
		)
	}
	args = append(args, "--", spec.Bucket, mountPath)

	cmd := exec.CommandContext(ctx, mm.mountBin, args...)
	env := buildSanitizedEnv(mm.baseMountDir, nil)
	if req.Credentials.AccessKeyID != "" {
		env = append(env,
			"AWS_ACCESS_KEY_ID="+req.Credentials.AccessKeyID,
			"AWS_SECRET_ACCESS_KEY="+req.Credentials.SecretAccessKey,
			"AWS_SESSION_TOKEN="+req.Credentials.SessionToken,
		)
	}
	cmd.Env = env

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return protocol.MountInfo{}, fmt.Errorf("mount-s3 %s -> %s: %w: %s", spec.Bucket, mountPath, err, strings.TrimSpace(out.String()))
	}

	info := protocol.MountInfo{
		Alias:     spec.Alias,
		Bucket:    spec.Bucket,
		Prefix:    spec.Prefix,
		Path:      mountPath,
		Mode:      mode,
		MountedAt: time.Now().UTC(),
	}

	mm.mu.Lock()
	mm.mounts[spec.Alias] = activeMount{info: info, spec: spec}
	mm.mu.Unlock()
	return info, nil
}

// Unmount detaches an S3 mount cleanly.
func (mm *MountManager) Unmount(ctx context.Context, alias string) error {
	mm.mu.Lock()
	m, ok := mm.mounts[alias]
	if ok {
		delete(mm.mounts, alias)
	}
	mm.mu.Unlock()
	if !ok {
		return fmt.Errorf("mount %q not found", alias)
	}
	return unmountPath(ctx, m.info.Path)
}

// UnmountAll cleanly unmounts all active FUSE mounts before /suspend or /terminate.
func (mm *MountManager) UnmountAll(ctx context.Context) {
	mm.mu.Lock()
	items := slices.Collect(maps.Values(mm.mounts))
	mm.mounts = make(map[string]activeMount)
	mm.mu.Unlock()

	for _, m := range items {
		_ = unmountPath(ctx, m.info.Path)
	}
}

// List returns currently mounted S3 volumes.
func (mm *MountManager) List() []protocol.MountInfo {
	mm.mu.RLock()
	defer mm.mu.RUnlock()
	out := make([]protocol.MountInfo, 0, len(mm.mounts))
	for _, m := range mm.mounts {
		out = append(out, m.info)
	}
	return out
}

func validateAlias(alias string) error {
	if alias == "" || alias == "." || alias == ".." {
		return errors.New("valid mount alias is required")
	}
	if strings.HasPrefix(alias, "-") {
		return errors.New("mount alias must not start with '-'")
	}
	for _, r := range alias {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.'
		if !ok {
			return fmt.Errorf("mount alias %q contains invalid character %q", alias, r)
		}
	}
	return nil
}

func unmountPath(ctx context.Context, path string) error {
	if _, err := exec.LookPath("fusermount3"); err == nil {
		return exec.CommandContext(ctx, "fusermount3", "-u", path).Run()
	}
	if _, err := exec.LookPath("fusermount"); err == nil {
		return exec.CommandContext(ctx, "fusermount", "-u", path).Run()
	}
	return exec.CommandContext(ctx, "umount", path).Run()
}
