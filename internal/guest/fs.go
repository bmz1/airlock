package guest

import (
	"archive/tar"
	"bufio"
	"cmp"
	"compress/gzip"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/bmz1/airlock/internal/protocol"
)

const (
	maxTarEntries           = 20_000
	maxTarFileBytes         = 64 << 20  // 64 MiB per file
	maxTarTotalBytes        = 256 << 20 // 256 MiB total extracted
	maxTarDecompressedBytes = maxTarTotalBytes + (16 << 20)
	maxReadFileBytes        = 16 << 20  // 16 MiB max returned per read
	maxScanFileBytes        = 256 << 20 // 256 MiB max scanned for line-range reads
	maxListDirEntries       = 5_000     // Bounded directory listing entries
)

// FSManager implements workspace-confined filesystem operations using Go's kernel-enforced os.Root.
type FSManager struct {
	workspaceDir string
	root         *os.Root
	chownFiles   bool
	sandboxUID   int
	sandboxGID   int
}

// NewFSManager constructs an FSManager confined to workspaceDir via os.OpenRoot.
// When running as root, newly created files and directories are chowned to sandboxUser.
func NewFSManager(workspaceDir, sandboxUser string) (*FSManager, error) {
	abs, err := filepath.Abs(workspaceDir)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace dir: %w", err)
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return nil, fmt.Errorf("create workspace dir: %w", err)
	}
	uid, gid, drop, err := lookupSandboxUIDGID(sandboxUser)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("open workspace root: %w", err)
	}
	return &FSManager{
		workspaceDir: abs,
		root:         root,
		chownFiles:   drop,
		sandboxUID:   int(uid),
		sandboxGID:   int(gid),
	}, nil
}

// MkdirAll creates rel (and any missing parents) strictly inside workspaceDir via os.Root
// and chowns newly created directories to sandboxUser when running as root.
func (f *FSManager) MkdirAll(rel string, perm os.FileMode) error {
	return mkdirAllOwned(f.root, rel, perm, f.chownFiles, f.sandboxUID, f.sandboxGID)
}

func (f *FSManager) chownFile(file *os.File) error {
	if !f.chownFiles {
		return nil
	}
	return file.Chown(f.sandboxUID, f.sandboxGID)
}

func mkdirAllOwned(root *os.Root, rel string, perm os.FileMode, chown bool, uid, gid int) error {
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == "" {
		return nil
	}
	if !chown {
		return root.MkdirAll(cleaned, perm)
	}

	parts := strings.Split(filepath.ToSlash(cleaned), "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		if info, err := root.Lstat(cur); err == nil {
			if !info.IsDir() {
				return fmt.Errorf("%q exists and is not a directory", cur)
			}
			continue
		}
		if err := root.Mkdir(cur, perm); err != nil {
			if _, statErr := root.Stat(cur); statErr != nil {
				return err
			}
			continue
		}
		if df, err := root.Open(cur); err == nil {
			_ = df.Chown(uid, gid)
			_ = df.Close()
		}
	}
	return nil
}

// Close releases the underlying os.Root directory handle.
func (f *FSManager) Close() error {
	if f.root != nil {
		return f.root.Close()
	}
	return nil
}

// resolveRelPath resolves a user-supplied cwd + path strictly into a relative path within workspaceDir.
// Returns "." for the workspace root itself, or an error if the path attempts to escape workspaceDir.
func resolveRelPath(workspaceDir, cwd, p string) (string, error) {
	baseRel := "."
	if strings.TrimSpace(cwd) != "" {
		r, err := toWorkspaceRel(workspaceDir, cwd)
		if err != nil {
			return "", fmt.Errorf("invalid cwd %q: %w", cwd, err)
		}
		baseRel = r
	}

	if strings.TrimSpace(p) == "" {
		return baseRel, nil
	}

	if filepath.IsAbs(p) {
		r, err := toWorkspaceRel(workspaceDir, p)
		if err != nil {
			return "", fmt.Errorf("path %q escapes workspace: %w", p, err)
		}
		return r, nil
	}

	joined := filepath.Clean(filepath.Join(baseRel, p))
	if joined == ".." || strings.HasPrefix(joined, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes workspace", p)
	}
	return joined, nil
}

func toWorkspaceRel(workspaceDir, target string) (string, error) {
	if filepath.IsAbs(target) {
		rel, err := filepath.Rel(workspaceDir, filepath.Clean(target))
		if err != nil {
			return "", err
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", errors.New("outside workspace")
		}
		return rel, nil
	}
	cleaned := filepath.Clean(target)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", errors.New("outside workspace")
	}
	return cleaned, nil
}

// resolveConfinedDir resolves a directory strictly within workspaceDir and returns its absolute host path.
func resolveConfinedDir(workspaceDir, dir string) (string, error) {
	rel, err := resolveRelPath(workspaceDir, "", dir)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return workspaceDir, nil
	}
	return filepath.Join(workspaceDir, rel), nil
}

// WriteTarGz extracts a gzip-compressed tar stream into cwd inside workspaceDir via os.Root.
func (f *FSManager) WriteTarGz(r io.Reader, cwd string) (int, error) {
	subRel, err := resolveRelPath(f.workspaceDir, "", cwd)
	if err != nil {
		return 0, err
	}

	targetRoot := f.root
	if subRel != "." {
		if err := f.MkdirAll(subRel, 0o755); err != nil {
			return 0, fmt.Errorf("mkdir target: %w", err)
		}
		sub, err := f.root.OpenRoot(subRel)
		if err != nil {
			return 0, fmt.Errorf("open target root: %w", err)
		}
		defer sub.Close()
		targetRoot = sub
	}

	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	// Cap total decompressed bytes before tar.NewReader to prevent PAX header OOM bombs.
	// Use +1 so hitting the exact limit on a 512-byte tar boundary is still detected.
	limited := &io.LimitedReader{R: gz, N: maxTarDecompressedBytes + 1}
	count, err := extractTarToRoot(tar.NewReader(limited), targetRoot, f.chownFiles, f.sandboxUID, f.sandboxGID)
	if err != nil {
		return count, err
	}
	if limited.N <= 0 {
		return count, fmt.Errorf("tar archive exceeds max decompressed size (%d bytes)", maxTarDecompressedBytes)
	}
	return count, nil
}

func extractTarToRoot(tr *tar.Reader, targetRoot *os.Root, chown bool, uid, gid int) (int, error) {
	var (
		count      int
		entries    int
		totalBytes int64
	)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return count, nil
		}
		if err != nil {
			return count, fmt.Errorf("read tar entry: %w", err)
		}
		entries++
		if entries > maxTarEntries {
			return count, fmt.Errorf("tar archive exceeds maximum entry limit (%d)", maxTarEntries)
		}

		name := filepath.Clean(hdr.Name)
		if name == "." || name == "" {
			continue
		}
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return count, fmt.Errorf("illegal tar path escapes target dir: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o755
			}
			if err := mkdirAllOwned(targetRoot, name, mode, chown, uid, gid); err != nil {
				return count, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size > maxTarFileBytes {
				return count, fmt.Errorf("tar file %q exceeds max file size (%d bytes)", hdr.Name, maxTarFileBytes)
			}
			if parent := filepath.Dir(name); parent != "." {
				if err := mkdirAllOwned(targetRoot, parent, 0o755, chown, uid, gid); err != nil {
					return count, err
				}
			}
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			remaining := maxTarTotalBytes - totalBytes
			limit := min(int64(maxTarFileBytes), remaining)
			n, err := writeStagedFile(targetRoot, name, mode, chown, uid, gid, func(out *os.File) (int64, error) {
				written, copyErr := io.Copy(out, io.LimitReader(tr, limit+1))
				if copyErr != nil {
					return written, copyErr
				}
				if written > limit {
					return written, fmt.Errorf("tar archive exceeds extraction size limit")
				}
				return written, nil
			})
			if err != nil {
				return count, err
			}
			totalBytes += n
			count++
		case tar.TypeSymlink:
			if filepath.IsAbs(hdr.Linkname) {
				return count, fmt.Errorf("absolute symlink target disallowed: %q", hdr.Linkname)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(name), hdr.Linkname))
			if resolved == ".." || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) {
				return count, fmt.Errorf("symlink target escapes target dir: %q", hdr.Linkname)
			}
			if parent := filepath.Dir(name); parent != "." {
				if err := mkdirAllOwned(targetRoot, parent, 0o755, chown, uid, gid); err != nil {
					return count, err
				}
			}
			_ = targetRoot.Remove(name)
			if err := targetRoot.Symlink(hdr.Linkname, name); err != nil {
				return count, err
			}
			count++
		}
	}
}

// WriteJSONFiles writes one or more UTF-8 files cleanly within workspaceDir via os.Root.
func (f *FSManager) WriteJSONFiles(req protocol.FileWriteJSONRequest) (int, error) {
	for _, item := range req.Files {
		if strings.TrimSpace(item.Path) == "" {
			return 0, errors.New("file path is required")
		}
		rel, err := resolveRelPath(f.workspaceDir, req.Cwd, item.Path)
		if err != nil {
			return 0, err
		}
		if rel == "." {
			return 0, errors.New("cannot overwrite workspace root as a file")
		}
		if parent := filepath.Dir(rel); parent != "." {
			if err := f.MkdirAll(parent, 0o755); err != nil {
				return 0, fmt.Errorf("mkdir parent for %s: %w", rel, err)
			}
		}
		mode := os.FileMode(item.Mode) & 0o777
		if mode == 0 {
			mode = 0o644
		}
		if _, err := writeStagedFile(f.root, rel, mode, f.chownFiles, f.sandboxUID, f.sandboxGID, func(file *os.File) (int64, error) {
			n, writeErr := file.WriteString(item.Content)
			return int64(n), writeErr
		}); err != nil {
			return 0, fmt.Errorf("write %s: %w", rel, err)
		}
	}
	return len(req.Files), nil
}

// writeStagedFile creates a fresh regular file in the same parent directory inside root
// using O_CREATE|O_EXCL (so a pre-existing FIFO can never block openat2), populates and
// chowns it, closes it, and atomically renames it into place.
func writeStagedFile(root *os.Root, rel string, mode os.FileMode, chown bool, uid, gid int, writeFn func(*os.File) (int64, error)) (int64, error) {
	parent := filepath.Dir(rel)
	tmpBase := ".airlock-tmp-" + strings.ToLower(rand.Text()[:12])
	tmpRel := tmpBase
	if parent != "." {
		tmpRel = filepath.Join(parent, tmpBase)
	}

	f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return 0, err
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	if chown {
		if err := f.Chown(uid, gid); err != nil {
			cleanup()
			return 0, err
		}
	}
	n, writeErr := writeFn(f)
	closeErr := f.Close()
	if writeErr != nil {
		_ = root.Remove(tmpRel)
		return n, writeErr
	}
	if closeErr != nil {
		_ = root.Remove(tmpRel)
		return n, closeErr
	}
	if err := root.Rename(tmpRel, rel); err != nil {
		_ = root.Remove(tmpRel)
		return n, err
	}
	return n, nil
}

// ReadFile opens a file via os.Root (bounded to maxReadFileBytes) or reads a 1-indexed inclusive line range.
func (f *FSManager) ReadFile(req protocol.FileReadRequest) ([]byte, error) {
	if strings.TrimSpace(req.Path) == "" {
		return nil, errors.New("path is required")
	}
	rel, err := resolveRelPath(f.workspaceDir, req.Cwd, req.Path)
	if err != nil {
		return nil, err
	}

	// Open with O_NONBLOCK and verify IsRegular() on the opened fd so a concurrent
	// symlink/FIFO swap (TOCTOU) cannot hang openat2 indefinitely.
	file, err := f.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", req.Path)
	}

	if req.StartLine <= 0 && req.EndLine <= 0 {
		data, err := io.ReadAll(io.LimitReader(file, maxReadFileBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxReadFileBytes {
			return nil, fmt.Errorf("file exceeds max read size (%d bytes); use startLine/endLine", maxReadFileBytes)
		}
		return data, nil
	}

	start := max(req.StartLine, 1)

	var b strings.Builder
	scanLimit := &io.LimitedReader{R: file, N: maxScanFileBytes + 1}
	scanner := bufio.NewScanner(scanLimit)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo < start {
			continue
		}
		if req.EndLine > 0 && lineNo > req.EndLine {
			break
		}
		line := scanner.Text()
		if b.Len()+len(line)+1 > maxReadFileBytes {
			return nil, fmt.Errorf("requested line range exceeds max read size (%d bytes)", maxReadFileBytes)
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if scanLimit.N <= 0 && (lineNo < start || (req.EndLine > 0 && lineNo < req.EndLine)) {
		return nil, fmt.Errorf("file exceeds max line-range scan limit (%d bytes) before reaching requested lines", maxScanFileBytes)
	}
	return []byte(b.String()), nil
}

// Mkdir creates a directory and parents inside workspaceDir via os.Root.
func (f *FSManager) Mkdir(req protocol.MkdirRequest) (string, error) {
	if strings.TrimSpace(req.Path) == "" {
		return "", errors.New("path is required")
	}
	rel, err := resolveRelPath(f.workspaceDir, req.Cwd, req.Path)
	if err != nil {
		return "", err
	}
	if rel != "." {
		if err := f.MkdirAll(rel, 0o755); err != nil {
			return "", err
		}
	}
	if rel == "." {
		return f.workspaceDir, nil
	}
	return filepath.Join(f.workspaceDir, rel), nil
}

// ListDir returns entries in the given directory inside workspaceDir via os.Root.
func (f *FSManager) ListDir(dir string) (protocol.FileListResponse, error) {
	rel, err := resolveRelPath(f.workspaceDir, "", dir)
	if err != nil {
		return protocol.FileListResponse{}, err
	}

	dirFile, err := f.root.Open(rel)
	if err != nil {
		return protocol.FileListResponse{}, err
	}
	defer dirFile.Close()

	dirEntries, err := dirFile.ReadDir(maxListDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return protocol.FileListResponse{}, err
	}
	truncated := false
	if len(dirEntries) > maxListDirEntries {
		dirEntries = dirEntries[:maxListDirEntries]
		truncated = true
	}

	absDir := f.workspaceDir
	if rel != "." {
		absDir = filepath.Join(f.workspaceDir, rel)
	}

	entries := make([]protocol.FileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		info, err := de.Info()
		if err != nil {
			continue
		}
		entries = append(entries, protocol.FileEntry{
			Name:  de.Name(),
			Path:  filepath.Join(absDir, de.Name()),
			IsDir: de.IsDir(),
			Size:  info.Size(),
			Mode:  info.Mode().String(),
			MTime: info.ModTime().UTC(),
		})
	}
	slices.SortFunc(entries, func(a, b protocol.FileEntry) int {
		if a.IsDir != b.IsDir {
			if a.IsDir {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Name, b.Name)
	})

	return protocol.FileListResponse{
		Path:      absDir,
		Entries:   entries,
		Truncated: truncated,
	}, nil
}
