package guest

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bmz1/airlock/internal/protocol"
)

// MountManager manages Amazon S3 Files mounts (`mount -t s3files` via amazon-efs-utils)
// inside the MicroVM, confined under /mnt/s3 using os.Root to prevent symlink escapes.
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
		mountBin:     "mount",
		mounts:       make(map[string]activeMount),
	}
}

var (
	s3FileSystemIDRe  = regexp.MustCompile(`^fs-[0-9a-f]{8,40}$`)
	s3AccessPointIDRe = regexp.MustCompile(`^fsap-[0-9a-f]{8,40}$`)
	awsRegionRe       = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
)

// ValidateS3FileSystemID validates an Amazon S3 Files filesystem identifier (fs-...).
func ValidateS3FileSystemID(id string) error {
	if id == "" {
		return errors.New("fileSystemId is required")
	}
	if !s3FileSystemIDRe.MatchString(id) {
		return fmt.Errorf("invalid S3 Files fileSystemId %q (expected fs-...)", id)
	}
	return nil
}

// ValidateS3AccessPointID validates an optional Amazon S3 Files access point identifier (fsap-...).
func ValidateS3AccessPointID(id string) error {
	if id == "" {
		return nil
	}
	if !s3AccessPointIDRe.MatchString(id) {
		return fmt.Errorf("invalid S3 Files accessPointId %q (expected fsap-...)", id)
	}
	return nil
}

// ValidateS3Subpath rejects mount option delimiters, IAM wildcards/variables, backslashes,
// control characters, leading '-', and '..' path traversal segments.
func ValidateS3Subpath(subpath string) error {
	if subpath == "" {
		return nil
	}
	trimmed := strings.TrimSpace(subpath)
	if strings.HasPrefix(trimmed, "-") {
		return errors.New("subpath must not start with '-'")
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return errors.New("subpath must not contain whitespace or control characters")
		}
		if r == '*' || r == '?' || r == '$' || r == '\\' || r == ',' || r == ':' {
			return fmt.Errorf("subpath must not contain %q", r)
		}
	}
	for seg := range strings.SplitSeq(trimmed, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("subpath must not contain %q segment", seg)
		}
	}
	return nil
}

// ValidateAWSRegion validates an optional AWS region string to prevent mount option injection.
func ValidateAWSRegion(region string) error {
	if region == "" {
		return nil
	}
	if !awsRegionRe.MatchString(region) {
		return fmt.Errorf("invalid AWS region %q", region)
	}
	return nil
}

// ValidateMountSpec validates alias, fileSystemId, accessPointId, subpath, mode, region, and path confinement.
func ValidateMountSpec(baseMountDir string, spec protocol.MountSpec) (mountPath, mode string, err error) {
	if err := validateAlias(spec.Alias); err != nil {
		return "", "", err
	}
	if err := ValidateS3FileSystemID(spec.FileSystemID); err != nil {
		return "", "", err
	}
	if err := ValidateS3AccessPointID(spec.AccessPointID); err != nil {
		return "", "", err
	}
	if err := ValidateS3Subpath(spec.Subpath); err != nil {
		return "", "", err
	}
	if err := ValidateAWSRegion(spec.Region); err != nil {
		return "", "", err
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
		if err != nil || rel == "." || filepath.Dir(rel) != "." {
			return "", "", fmt.Errorf("mount path %q must be a direct child of %s", spec.Path, baseAbs)
		}
		mountPath = filepath.Join(baseAbs, rel)
	}
	return mountPath, mode, nil
}

// Mount attaches an Amazon S3 Files filesystem via `mount -t s3files` using scoped temporary STS credentials.
func (mm *MountManager) Mount(ctx context.Context, req protocol.MountWithCreds) (protocol.MountInfo, error) {
	spec := req.Spec
	mountPath, mode, err := ValidateMountSpec(mm.baseMountDir, spec)
	if err != nil {
		return protocol.MountInfo{}, err
	}
	spec.Mode = mode
	mm.mu.Lock()
	defer mm.mu.Unlock()
	for alias, mounted := range mm.mounts {
		if alias == spec.Alias || mounted.info.Path == mountPath {
			return protocol.MountInfo{}, fmt.Errorf("mount alias or path already in use: %s", alias)
		}
	}

	baseAbs, err := filepath.Abs(cmp.Or(mm.baseMountDir, "/mnt/s3"))
	if err != nil {
		return protocol.MountInfo{}, fmt.Errorf("resolve base mount dir: %w", err)
	}
	if err := os.MkdirAll(baseAbs, 0o755); err != nil {
		return protocol.MountInfo{}, fmt.Errorf("mkdir base mount dir: %w", err)
	}
	relMount, err := filepath.Rel(baseAbs, mountPath)
	if err != nil || relMount == "." || relMount == ".." || strings.HasPrefix(relMount, ".."+string(filepath.Separator)) {
		return protocol.MountInfo{}, fmt.Errorf("mount path %q escapes %s", mountPath, baseAbs)
	}

	// Confine mountpoint creation & symlink verification via os.Root so unprivileged
	// processes can never redirect a root mount onto an arbitrary host path.
	mountRoot, err := os.OpenRoot(baseAbs)
	if err != nil {
		return protocol.MountInfo{}, fmt.Errorf("open base mount root: %w", err)
	}
	defer mountRoot.Close()

	if err := mountRoot.MkdirAll(relMount, 0o755); err != nil {
		return protocol.MountInfo{}, fmt.Errorf("mkdir mountpoint: %w", err)
	}
	infoStat, err := mountRoot.Lstat(relMount)
	if err != nil {
		return protocol.MountInfo{}, fmt.Errorf("stat mountpoint: %w", err)
	}
	if !infoStat.IsDir() || infoStat.Mode()&os.ModeSymlink != 0 {
		return protocol.MountInfo{}, fmt.Errorf("mountpoint %q must be a real directory", relMount)
	}

	if _, err := exec.LookPath("mount.s3files"); err != nil {
		return protocol.MountInfo{}, fmt.Errorf("amazon-efs-utils (mount.s3files) not installed in image: %w", err)
	}

	opts := []string{"tls", "iam"}
	if mode == "ro" {
		opts = append(opts, "ro")
	}
	if spec.AccessPointID != "" {
		opts = append(opts, "accesspoint="+spec.AccessPointID)
	}
	if spec.Region != "" {
		opts = append(opts, "region="+spec.Region)
	}

	source := spec.FileSystemID + ":/"
	if sub := strings.Trim(strings.TrimSpace(spec.Subpath), "/"); sub != "" {
		source += sub
	}

	args := []string{"-t", "s3files", "-o", strings.Join(opts, ","), "--", source, mountPath}
	cmd := exec.CommandContext(ctx, mm.mountBin, args...)
	// Use /root as HOME for root-executed mount.s3files rather than world-readable /mnt/s3.
	env := buildSanitizedEnv("/root", nil)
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
		return protocol.MountInfo{}, fmt.Errorf("mount -t s3files %s -> %s: %w: %s", source, mountPath, err, strings.TrimSpace(out.String()))
	}

	info := protocol.MountInfo{
		Alias:         spec.Alias,
		FileSystemID:  spec.FileSystemID,
		AccessPointID: spec.AccessPointID,
		Subpath:       spec.Subpath,
		Path:          mountPath,
		Mode:          mode,
		MountedAt:     time.Now().UTC(),
	}

	mm.mounts[spec.Alias] = activeMount{info: info, spec: spec}
	return info, nil
}

// Unmount detaches an Amazon S3 Files mount cleanly.
func (mm *MountManager) Unmount(ctx context.Context, alias string) error {
	mm.mu.Lock()
	defer mm.mu.Unlock()
	return mm.unmountLocked(ctx, alias)
}

func (mm *MountManager) unmountLocked(ctx context.Context, alias string) error {
	m, ok := mm.mounts[alias]
	if !ok {
		return fmt.Errorf("mount %q not found", alias)
	}
	if err := unmountPath(ctx, m.info.Path); err != nil {
		return fmt.Errorf("unmount %q: %w", alias, err)
	}
	delete(mm.mounts, alias)
	return nil
}

// UnmountAll retains any failed mounts so the lifecycle hook can retry.
func (mm *MountManager) UnmountAll(ctx context.Context) error {
	mm.mu.Lock()
	defer mm.mu.Unlock()
	var errs []error
	for alias := range mm.mounts {
		if err := mm.unmountLocked(ctx, alias); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// List returns currently mounted Amazon S3 Files volumes.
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
	return exec.CommandContext(ctx, "umount", "--", path).Run()
}
